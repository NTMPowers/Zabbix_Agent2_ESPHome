// SPDX-License-Identifier: AGPL-3.0-only

#include "zabbix_agent2.h"

#include "esphome/components/json/json_util.h"
#include "esphome/components/network/util.h"
#include "esphome/core/entity_base.h"
#include "esphome/core/log.h"

#include <algorithm>
#include <array>
#include <arpa/inet.h>
#include <cctype>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <span>
#include <fcntl.h>
#include <inttypes.h>
#include <memory>
#include <netdb.h>
#include <new>
#include <netinet/tcp.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <esp_heap_caps.h>
#include <esp_netif.h>
#include <esp_random.h>
#include <esp_timer.h>

namespace esphome::zabbix_agent2 {

static const char *const TAG = "zabbix_agent2";
static constexpr size_t MAX_ZBX_PACKET_SIZE = 262144;
static constexpr int64_t SENDER_MAX_AGE_MS = 5000;
// Attempts to find memory for one value before Zabbix is told it cannot be sent (about a minute).
static constexpr uint8_t MAX_VALUE_BUILD_FAILURES = 5;
static constexpr const char *VALUE_TOO_LARGE = "Value is too large for the device to send";
static constexpr uint32_t SENDER_BATCH_DELAY_MS = 50;
static constexpr UBaseType_t NETWORK_TASK_PRIORITY = 1;

// ESPHome runs its main loop pinned to core 1. A TLS handshake is about a second of pure
// calculation, so keep it on the other core when there is one.
static BaseType_t network_task_core() {
#if CONFIG_FREERTOS_UNICORE
  return tskNO_AFFINITY;
#else
  return 0;
#endif
}

enum class DiscoveryValueType : uint8_t { INT, FLOAT, TEXT };

static DiscoveryValueType discovery_value_type(EntityDomain domain) {
  switch (domain) {
    case EntityDomain::BINARY_SENSOR:
    case EntityDomain::SWITCH:
      return DiscoveryValueType::INT;
    case EntityDomain::TEXT_SENSOR:
    case EntityDomain::SELECT:
      return DiscoveryValueType::TEXT;
    case EntityDomain::SENSOR:
    case EntityDomain::NUMBER:
      return DiscoveryValueType::FLOAT;
  }
  return DiscoveryValueType::FLOAT;
}

struct PassiveTaskCtx {
  ZabbixAgent2Component *self;
  int fd;
};

struct SenderTaskCtx {
  ZabbixAgent2Component *self;
  size_t cluster_index;
};

std::string ZabbixAgent2Component::wrap_key_(const std::string &key) const {
  if (!this->discovery_enabled_ || key.empty())
    return key;
  std::string open = "esp32[";
  if (key.rfind(open, 0) == 0 && key.back() == ']')
    return key;
  const char *suffix = "tf";
  for (const auto &ent : this->entities_) {
    if (ent.key == key) {
      switch (discovery_value_type(ent.domain)) {
        case DiscoveryValueType::INT:
          suffix = "ti";
          break;
        case DiscoveryValueType::FLOAT:
          suffix = "tf";
          break;
        case DiscoveryValueType::TEXT:
          suffix = "tt";
          break;
      }
      break;
    }
  }
  return open + key + "," + suffix + "]";
}

std::string ZabbixAgent2Component::unwrap_key_(const std::string &key) const {
  if (!this->discovery_enabled_)
    return key;
  std::string open = "esp32[";
  if (key.size() > open.size() + 1 && key.rfind(open, 0) == 0 && key.back() == ']') {
    std::string inner = key.substr(open.size(), key.size() - open.size() - 1);
    size_t comma = inner.rfind(',');
    if (comma != std::string::npos) {
      std::string suffix = inner.substr(comma + 1);
      if (suffix == "ti" || suffix == "tf" || suffix == "tt" ||
          suffix == "pi" || suffix == "pf" || suffix == "pt")
        inner = inner.substr(0, comma);
    }
    return inner;
  }
  return key;
}

int64_t ZabbixAgent2Component::now_ms_() {
  return esp_timer_get_time() / 1000LL;
}

void ZabbixAgent2Component::capture_timestamp_if_synced_(int64_t &clock_out, int32_t &ns_out) {
  struct timeval tv{};
  gettimeofday(&tv, nullptr);
  if (tv.tv_sec >= 1700000000) {
    clock_out = static_cast<int64_t>(tv.tv_sec);
    ns_out = static_cast<int32_t>(tv.tv_usec) * 1000;
  } else {
    clock_out = 0;
    ns_out = 0;
  }
}

bool ZabbixAgent2Component::parse_endpoint_(const std::string &str, uint16_t default_port,
                                            ServerEndpoint &out) {
  std::string s = str;
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front())))
    s.erase(s.begin());
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back())))
    s.pop_back();
  if (s.empty())
    return false;

  auto colon = s.rfind(':');
  if (colon != std::string::npos) {
    out.host = s.substr(0, colon);
    std::string port_str = s.substr(colon + 1);
    long p = std::strtol(port_str.c_str(), nullptr, 10);
    if (p <= 0 || p > 65535)
      return false;
    out.port = static_cast<uint16_t>(p);
  } else {
    out.host = s;
    out.port = default_port;
  }
  return !out.host.empty();
}

int64_t ZabbixAgent2Component::parse_zbx_delay_ms_(const std::string &delay_str) {
  if (delay_str.empty())
    return 60000;

  size_t semi = delay_str.find(';');
  std::string base = (semi == std::string::npos) ? delay_str : delay_str.substr(0, semi);
  if (base.empty())
    return 0;

  char *endptr = nullptr;
  long long val = std::strtoll(base.c_str(), &endptr, 10);
  if (endptr == base.c_str() || val < 0)
    return 60000;
  if (endptr != nullptr && *endptr == '-') {
    char *end2 = nullptr;
    long long val2 = std::strtoll(endptr + 1, &end2, 10);
    if (end2 != endptr + 1 && val2 > 0) {
      val = val2;
      endptr = end2;
    }
  }
  if (val == 0)
    return 0;

  int64_t mult = 1000LL;
  if (endptr != nullptr && *endptr != '\0') {
    switch (*endptr) {
      case 's':
        mult = 1000LL;
        break;
      case 'm':
        mult = 60LL * 1000LL;
        break;
      case 'h':
        mult = 3600LL * 1000LL;
        break;
      case 'd':
        mult = 86400LL * 1000LL;
        break;
      case 'w':
        mult = 7LL * 86400LL * 1000LL;
        break;
      default:
        break;
    }
  }
  return static_cast<int64_t>(val) * mult;
}

void ZabbixAgent2Component::add_allowed_server(const std::string &entry) {
  AllowedCidr item;
  item.raw = entry;

  auto slash = entry.find('/');
  std::string ip_part = (slash == std::string::npos) ? entry : entry.substr(0, slash);
  struct in_addr addr{};
  if (inet_pton(AF_INET, ip_part.c_str(), &addr) == 1) {
    uint32_t prefix_len = 32;
    if (slash != std::string::npos) {
      long p = std::strtol(entry.substr(slash + 1).c_str(), nullptr, 10);
      if (p < 0)
        p = 0;
      if (p > 32)
        p = 32;
      prefix_len = static_cast<uint32_t>(p);
    }
    uint32_t mask = (prefix_len == 0) ? 0U : (0xFFFFFFFFU << (32U - prefix_len));
    item.is_cidr_or_ip = true;
    item.mask = mask;
    item.network = ntohl(addr.s_addr) & mask;
  }
  this->allowed_servers_.push_back(std::move(item));
}

bool ZabbixAgent2Component::parse_cluster_spec_(const std::string &cluster_spec,
                                                ActiveServerCluster &cluster) {
  size_t start = 0;
  while (start < cluster_spec.size()) {
    size_t semi = cluster_spec.find(';', start);
    std::string part = (semi == std::string::npos) ? cluster_spec.substr(start)
                                                   : cluster_spec.substr(start, semi - start);
    ServerEndpoint ep;
    if (parse_endpoint_(part, 10051, ep)) {
      cluster.nodes.push_back(std::move(ep));
    }
    if (semi == std::string::npos)
      break;
    start = semi + 1;
  }
  return !cluster.nodes.empty();
}

void ZabbixAgent2Component::add_server_active_cluster(const std::string &cluster_spec) {
  ActiveServerCluster cluster;
  if (parse_cluster_spec_(cluster_spec, cluster)) {
    this->clusters_.push_back(std::move(cluster));
  }
}

void ZabbixAgent2Component::add_sender_cluster(const std::string &cluster_spec) {
  ActiveServerCluster cluster;
  if (parse_cluster_spec_(cluster_spec, cluster)) {
    this->sender_clusters_.push_back(std::move(cluster));
  }
}

void ZabbixAgent2Component::setup() {
  uint8_t rnd[16];
  esp_fill_random(rnd, sizeof(rnd));
  char hex[33];
  for (size_t i = 0; i < sizeof(rnd); ++i) {
    std::snprintf(&hex[i * 2], 3, "%02x", rnd[i]);
  }
  this->session_id_ = hex;

  this->snapshot_mutex_ = xSemaphoreCreateMutex();
  this->refresh_mutex_ = xSemaphoreCreateMutex();
  this->refresh_done_sem_ = xSemaphoreCreateBinary();
  this->sender_mutex_ = xSemaphoreCreateMutex();
  this->passive_slots_ = xSemaphoreCreateCounting(4, 4);
  if (this->sender_clusters_.size() > 32)
    ESP_LOGW(TAG, "Only the first 32 Zabbix sender destinations can be used");
  this->sender_task_running_.assign(this->sender_clusters_.size(), false);
  this->sender_active_cluster_index_.assign(this->sender_clusters_.size(), -1);
  for (size_t sender = 0; sender < this->sender_clusters_.size(); ++sender) {
    const auto &sender_nodes = this->sender_clusters_[sender].nodes;
    for (size_t active = 0; active < this->clusters_.size(); ++active) {
      const auto &active_nodes = this->clusters_[active].nodes;
      if (sender_nodes.size() == active_nodes.size() &&
          std::equal(sender_nodes.begin(), sender_nodes.end(), active_nodes.begin(),
                     [](const ServerEndpoint &a, const ServerEndpoint &b) {
                       return a.host == b.host && a.port == b.port;
                     })) {
        this->sender_active_cluster_index_[sender] = static_cast<int>(active);
        break;
      }
    }
  }

  if (!this->server_cert_issuer_.empty() || !this->server_cert_subject_.empty()) {
    this->tls_.set_server_cert_constraints(this->server_cert_issuer_, this->server_cert_subject_);
  }

  if (!this->tls_.init(!this->allowed_servers_.empty())) {
    ESP_LOGE(TAG, "TLS initialization failed");
    this->mark_failed();
    return;
  }

  this->snapshots_.reserve(this->entities_.size());
  for (const auto &ent : this->entities_) {
    this->snapshots_.push_back(ItemSnapshot{ent.key, ent.poller, false, ""});
  }
  this->sync_snapshots_from_entities_();

  BaseType_t ok = xTaskCreatePinnedToCore(&ZabbixAgent2Component::network_task_trampoline_,
                                          "zabbix_agent2", 10240, this, NETWORK_TASK_PRIORITY, &this->network_task_,
                                          network_task_core());
  if (ok != pdPASS) {
    ESP_LOGE(TAG, "Failed to create zabbix_agent2 FreeRTOS task");
    this->mark_failed();
  }
}

bool ZabbixAgent2Component::read_entity_state_(const BoundEntity &ent, bool &has_state,
                                               std::string &out_value) const {
  has_state = false;
  out_value.clear();

  switch (ent.domain) {
#ifdef USE_SENSOR
    case EntityDomain::SENSOR: {
      auto *s = static_cast<sensor::Sensor *>(ent.ptr);
      if (s != nullptr && s->has_state() && !std::isnan(s->state)) {
        int decimals = (ent.accuracy_decimals >= 0) ? ent.accuracy_decimals
                                                    : static_cast<int>(s->get_accuracy_decimals());
        if (decimals < 0)
          decimals = 0;
        if (decimals > 6)
          decimals = 6;
        char buf[40];
        std::snprintf(buf, sizeof(buf), "%.*f", decimals, static_cast<double>(s->state));
        out_value = buf;
        has_state = true;
      }
      return true;
    }
#endif
#ifdef USE_BINARY_SENSOR
    case EntityDomain::BINARY_SENSOR: {
      auto *bs = static_cast<binary_sensor::BinarySensor *>(ent.ptr);
      if (bs != nullptr && bs->has_state()) {
        out_value = bs->state ? "1" : "0";
        has_state = true;
      }
      return true;
    }
#endif
#ifdef USE_TEXT_SENSOR
    case EntityDomain::TEXT_SENSOR: {
      auto *ts = static_cast<text_sensor::TextSensor *>(ent.ptr);
      if (ts != nullptr && ts->has_state()) {
        out_value = ts->state;
        has_state = true;
      }
      return true;
    }
#endif
#ifdef USE_SWITCH
    case EntityDomain::SWITCH: {
      auto *sw = static_cast<switch_::Switch *>(ent.ptr);
      if (sw != nullptr) {
        out_value = sw->state ? "1" : "0";
        has_state = true;
      }
      return true;
    }
#endif
#ifdef USE_NUMBER
    case EntityDomain::NUMBER: {
      auto *num = static_cast<number::Number *>(ent.ptr);
      if (num != nullptr && num->has_state() && !std::isnan(num->state)) {
        char buf[40];
        if (ent.accuracy_decimals >= 0) {
          std::snprintf(buf, sizeof(buf), "%.*f", static_cast<int>(ent.accuracy_decimals),
                        static_cast<double>(num->state));
        } else {
          std::snprintf(buf, sizeof(buf), "%g", static_cast<double>(num->state));
        }
        out_value = buf;
        has_state = true;
      }
      return true;
    }
#endif
#ifdef USE_SELECT
    case EntityDomain::SELECT: {
      auto *sel = static_cast<select::Select *>(ent.ptr);
      if (sel != nullptr && sel->has_state()) {
        auto opt = sel->current_option();
        out_value.assign(opt.c_str(), opt.size());
        has_state = true;
      }
      return true;
    }
#endif
    default:
      return false;
  }
}

void ZabbixAgent2Component::sync_snapshots_from_entities_() {
  if (this->snapshot_mutex_ == nullptr)
    return;
  for (size_t i = 0; i < this->entities_.size(); ++i) {
    const auto &ent = this->entities_[i];
    // Only this task writes snapshots, so comparing needs no lock.
    auto &snap = this->snapshots_[i];
#ifdef USE_TEXT_SENSOR
    // Text can be long; do not copy it just to find out that it has not changed.
    if (ent.domain == EntityDomain::TEXT_SENSOR && ent.ptr != nullptr && snap.has_state) {
      auto *text = static_cast<text_sensor::TextSensor *>(ent.ptr);
      if (text->has_state() && text->state == snap.value)
        continue;
    }
#endif
    bool has_state = false;
    std::string val;
    this->read_entity_state_(ent, has_state, val);
    if (has_state == snap.has_state && val == snap.value)
      continue;
    // Still different on the next loop, so a busy lock only delays the update.
    if (xSemaphoreTake(this->snapshot_mutex_, pdMS_TO_TICKS(10)) != pdTRUE)
      return;
    snap.has_state = has_state;
    snap.value = std::move(val);
    xSemaphoreGive(this->snapshot_mutex_);
    if (has_state && !ent.update_via_callback && (ent.send_on_change || ent.send_on_update)) {
      this->send_trapper("", ent.key, snap.value);
    }
  }
}

void ZabbixAgent2Component::loop() {
  // Runs after all components (including LATE priority hubs like DebugComponent) finished setup().
  // Hand polling control over to Zabbix by stopping ESPHome's background timer on polled items.
  if (!this->pollers_initialized_) {
    this->pollers_initialized_ = true;
    for (const auto &ent : this->entities_) {
      if (ent.poller == nullptr)
        continue;
      bool keep_background_poll = false;
      for (const auto &other : this->entities_) {
        if (other.poller == ent.poller && (other.send_on_change || other.send_on_update)) {
          keep_background_poll = true;
          break;
        }
      }
      if (!keep_background_poll) {
        ent.poller->stop_poller();
        ent.poller->set_update_interval(SCHEDULER_DONT_RUN);
      }
    }
  }

  std::vector<PollingComponent *> to_poll;
  bool was_requested = false;

  if (this->refresh_mutex_ != nullptr &&
      xSemaphoreTake(this->refresh_mutex_, pdMS_TO_TICKS(5)) == pdTRUE) {
    if (this->refresh_pending_) {
      to_poll = std::move(this->pending_pollers_);
      this->pending_pollers_.clear();
      this->refresh_pending_ = false;
      was_requested = true;
    }
    xSemaphoreGive(this->refresh_mutex_);
  }

  for (PollingComponent *poller : to_poll) {
    if (poller != nullptr) {
      poller->update();
    }
  }

  this->sync_snapshots_from_entities_();

  if (was_requested && this->refresh_done_sem_ != nullptr) {
    xSemaphoreGive(this->refresh_done_sem_);
  }
}

void ZabbixAgent2Component::refresh_pollers_for_keys_(const std::vector<std::string> &keys) {
  if (keys.empty() || this->refresh_mutex_ == nullptr || this->refresh_done_sem_ == nullptr)
    return;

  std::vector<PollingComponent *> pollers;
  if (this->snapshot_mutex_ != nullptr &&
      xSemaphoreTake(this->snapshot_mutex_, pdMS_TO_TICKS(50)) == pdTRUE) {
    for (const auto &k : keys) {
      const std::string lookup_key = this->unwrap_key_(k);
      for (const auto &snap : this->snapshots_) {
        if (snap.key == lookup_key && snap.poller != nullptr) {
          if (std::find(pollers.begin(), pollers.end(), snap.poller) == pollers.end()) {
            pollers.push_back(snap.poller);
          }
          break;
        }
      }
    }
    xSemaphoreGive(this->snapshot_mutex_);
  }

  if (pollers.empty())
    return;

  if (xSemaphoreTake(this->refresh_mutex_, pdMS_TO_TICKS(50)) == pdTRUE) {
    xSemaphoreTake(this->refresh_done_sem_, 0);
    this->pending_pollers_ = std::move(pollers);
    this->refresh_pending_ = true;
    xSemaphoreGive(this->refresh_mutex_);
    xSemaphoreTake(this->refresh_done_sem_, pdMS_TO_TICKS(200));
  }
}

void ZabbixAgent2Component::send_trapper(const std::string &host, const std::string &key,
                                         const std::string &value) {
  if (this->sender_clusters_.empty()) {
    if (!this->sender_no_dest_warned_) {
      this->sender_no_dest_warned_ = true;
      ESP_LOGW(TAG,
               "Zabbix sender has no destination configured (server_sender, "
               "server_active and server are all unset or unusable); dropping sender items");
    }
    return;
  }

  if (this->sender_mutex_ == nullptr) {
    ESP_LOGW(TAG, "Zabbix sender unavailable; dropping value");
    return;
  }
  if (!network::is_connected()) {
    ESP_LOGW(TAG, "Network disconnected; dropping Zabbix sender value");
    return;
  }

  uint32_t all_mask =
      (this->sender_clusters_.size() >= 32) ? 0xFFFFFFFFU : ((1U << this->sender_clusters_.size()) - 1U);

  SenderQueueItem item;
  item.host = host.empty() ? this->hostname_ : host;
  item.key = this->wrap_key_(key);
  item.value = value;
  capture_timestamp_if_synced_(item.clock, item.ns);
  item.queued_ms = now_ms_();
  item.pending_cluster_mask = all_mask;

  if (xSemaphoreTake(this->sender_mutex_, pdMS_TO_TICKS(20)) == pdTRUE) {
    if (this->sender_queue_.size() >= this->sender_queue_size_) {
      ESP_LOGW(TAG, "Sender queue full (%zu), dropping oldest event", this->sender_queue_size_);
      this->sender_queue_.pop_front();
    }
    this->sender_queue_.push_back(std::move(item));
    for (size_t i = 0; i < this->sender_clusters_.size() && i < 32; ++i) {
      if (this->sender_task_running_[i])
        continue;
      auto *ctx = new (std::nothrow) SenderTaskCtx{this, i};
      if (ctx != nullptr &&
          xTaskCreatePinnedToCore(&ZabbixAgent2Component::sender_task_trampoline_,
                                  "zbx_sender", 10240, ctx, NETWORK_TASK_PRIORITY, nullptr,
                                  network_task_core()) == pdPASS) {
        this->sender_task_running_[i] = true;
      } else {
        delete ctx;
        const uint32_t bit = 1U << i;
        for (auto &queued : this->sender_queue_)
          queued.pending_cluster_mask &= ~bit;
        ESP_LOGW(TAG, "Failed to start Zabbix sender task for cluster %zu; dropping values", i);
      }
    }
    this->sender_queue_.erase(
        std::remove_if(this->sender_queue_.begin(), this->sender_queue_.end(),
                       [](const SenderQueueItem &queued) { return queued.pending_cluster_mask == 0U; }),
        this->sender_queue_.end());
    xSemaphoreGive(this->sender_mutex_);
  } else {
    ESP_LOGW(TAG, "Zabbix sender busy; dropping value");
  }
}

template<typename Out> static void append_json_escaped(Out &out, std::string_view in) {
  for (unsigned char c : in) {
    switch (c) {
      case '"':
        out += "\\\"";
        break;
      case '\\':
        out += "\\\\";
        break;
      case '\b':
        out += "\\b";
        break;
      case '\f':
        out += "\\f";
        break;
      case '\n':
        out += "\\n";
        break;
      case '\r':
        out += "\\r";
        break;
      case '\t':
        out += "\\t";
        break;
      default:
        if (c < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", c);
          out += buf;
        } else {
          out += static_cast<char>(c);
        }
    }
  }
}

enum class JsonResult : uint8_t { OK, TOO_LARGE, NO_MEMORY };

// Counts what would be written, so that the real buffer can be allocated once at its exact size.
struct SizeCounter {
  size_t size{0};
  void operator+=(char) { this->size++; }
  void operator+=(std::string_view text) { this->size += text.size(); }
};

struct JsonPacket {
  std::unique_ptr<char[]> data;
  size_t size{0};
  std::string_view view() const { return {this->data.get(), this->size}; }
  void operator+=(char c) { this->data[this->size++] = c; }
  void operator+=(std::string_view text) {
    std::memcpy(this->data.get() + this->size, text.data(), text.size());
    this->size += text.size();
  }
};

// Free memory to leave for TLS and the other tasks.
static constexpr size_t MEMORY_RESERVE = 16384;

static bool memory_available(size_t size) {
  return size <= heap_caps_get_largest_free_block(MALLOC_CAP_8BIT) &&
         size + MEMORY_RESERVE <= heap_caps_get_free_size(MALLOC_CAP_8BIT);
}

// json::build_json() cuts its output at 5120 bytes and keeps every value in memory twice, so
// packets that carry values are written here. `write` runs twice and must give the same output.
template<typename F> static JsonResult build_json_packet(JsonPacket &packet, F &&write) {
  packet.data.reset();
  packet.size = 0;
  SizeCounter counter;
  write(counter);
  if (counter.size > MAX_ZBX_PACKET_SIZE)
    return JsonResult::TOO_LARGE;
  if (!memory_available(counter.size))
    return JsonResult::NO_MEMORY;
  packet.data.reset(new (std::nothrow) char[counter.size]);
  if (!packet.data)
    return JsonResult::NO_MEMORY;
  write(packet);
  return JsonResult::OK;
}

template<typename Out> static void append_json_string(Out &out, std::string_view text) {
  out += '"';
  append_json_escaped(out, text);
  out += '"';
}

template<typename Out> static void append_json_clock(Out &out, int64_t clock, int32_t ns) {
  if (clock <= 0)
    return;
  out += ",\"clock\":";
  out += std::to_string(clock);
  out += ",\"ns\":";
  out += std::to_string(ns);
}

template<typename Out>
static void write_discovery_json(Out &out, const std::vector<BoundEntity> &entities) {
  out += "{\"data\":[";
  bool first = true;
  std::vector<std::string> seen;
  for (const auto &ent : entities) {
    if (ent.key.empty())
      continue;
    if (std::find(seen.begin(), seen.end(), ent.key) != seen.end())
      continue;
    seen.push_back(ent.key);

    std::string name = ent.name;
    std::string unit;
    std::string device_class;
    if (ent.base != nullptr) {
      auto *base = ent.base;
      if (name.empty()) {
        char namebuf[ENTITY_NAME_BUF_SIZE];
        size_t name_length = base->write_name_to(namebuf, sizeof(namebuf));
        name.assign(namebuf, std::min(name_length, sizeof(namebuf) - 1));
      }
      char unitbuf[48];
      size_t unit_copied = base->get_unit_of_measurement_ref().copy(unitbuf, sizeof(unitbuf) - 1);
      const char *unit_end =
          static_cast<const char *>(std::memchr(unitbuf, '\0', unit_copied));
      unit.assign(unitbuf, unit_end != nullptr ? static_cast<size_t>(unit_end - unitbuf) : unit_copied);
      std::array<char, MAX_DEVICE_CLASS_LENGTH> dcbuf{};
      const char *dc = base->get_device_class_to(dcbuf);
      if (dc != nullptr)
        device_class = dc;
    }

    const char *entity_name = "";
    const DiscoveryValueType type = discovery_value_type(ent.domain);
    const char *value_type = type == DiscoveryValueType::INT ? "int" :
                             type == DiscoveryValueType::TEXT ? "text" : "float";
    std::string accuracy;
    std::string state_class;
    switch (ent.domain) {
      case EntityDomain::SENSOR:
        entity_name = "sensor";
#ifdef USE_SENSOR
        if (ent.ptr != nullptr) {
          auto *s = static_cast<sensor::Sensor *>(ent.ptr);
          int decimals = (ent.accuracy_decimals >= 0)
                             ? ent.accuracy_decimals
                             : static_cast<int>(s->get_accuracy_decimals());
          if (decimals < 0)
            decimals = 0;
          if (decimals > 6)
            decimals = 6;
          accuracy = std::to_string(decimals);
          switch (s->get_state_class()) {
            case sensor::STATE_CLASS_MEASUREMENT:
              state_class = "measurement";
              break;
            case sensor::STATE_CLASS_TOTAL_INCREASING:
              state_class = "total_increasing";
              break;
            case sensor::STATE_CLASS_TOTAL:
              state_class = "total";
              break;
            case sensor::STATE_CLASS_MEASUREMENT_ANGLE:
              state_class = "measurement_angle";
              break;
            default:
              state_class = "none";
              break;
          }
        }
#endif
        break;
      case EntityDomain::BINARY_SENSOR:
        entity_name = "binary_sensor";
        break;
      case EntityDomain::TEXT_SENSOR:
        entity_name = "text_sensor";
        break;
      case EntityDomain::SWITCH:
        entity_name = "switch";
        break;
      case EntityDomain::NUMBER:
        entity_name = "number";
        if (ent.accuracy_decimals >= 0)
          accuracy = std::to_string(static_cast<int>(ent.accuracy_decimals));
        break;
      case EntityDomain::SELECT:
        entity_name = "select";
        break;
    }
    const bool is_trapper = ent.send_on_change || ent.send_on_update;
    const char *access = is_trapper ? "trapper" : "poll";
    std::string delay_str = "1m";
    if (ent.poll_interval_ms > 0 && ent.poll_interval_ms != SCHEDULER_DONT_RUN)
      delay_str = std::to_string(std::max<uint32_t>(ent.poll_interval_ms / 1000, 1)) + "s";
    std::string description = ent.description;
    if (!ent.has_description) {
      description = name.empty() ? entity_name : name;
      description += " (";
      description += entity_name;
      if (!unit.empty())
        description += ", unit: " + unit;
      if (!device_class.empty())
        description += ", device class: " + device_class;
      if (!state_class.empty())
        description += ", state class: " + state_class;
      if (!accuracy.empty())
        description += ", accuracy: " + accuracy;
      description += ")";
    }

    if (!first)
      out += ',';
    first = false;
    out += "{\"{#KEY}\":\"";
    append_json_escaped(out, ent.key);
    out += "\",\"{#NAME}\":\"";
    append_json_escaped(out, name);
    out += "\",\"{#ENTITY}\":\"";
    out += entity_name;
    out += "\",\"{#UNIT}\":\"";
    append_json_escaped(out, unit);
    out += "\",\"{#DEVICE_CLASS}\":\"";
    append_json_escaped(out, device_class);
    out += "\",\"{#ACCESS}\":\"";
    out += access;
    out += "\",\"{#TYPE}\":\"";
    out += value_type;
    out += "\",\"{#ACCURACY}\":\"";
    out += accuracy;
    out += "\",\"{#DELAY}\":\"";
    out += delay_str;
    out += "\",\"{#STATECLASS}\":\"";
    append_json_escaped(out, state_class);
    out += "\",\"{#DESCRIPTION}\":\"";
    append_json_escaped(out, description);
    out += "\"}";
  }
  out += "]}";
}

ZabbixAgent2Component::KeyEvalResult ZabbixAgent2Component::eval_key_(const std::string &key,
                                                                     std::string &out_value,
                                                                     std::string &out_error) {
  if (key == "agent.ping") {
    out_value = "1";
    return KeyEvalResult::OK;
  }
  if (key == "agent.version") {
    out_value = ZABBIX_AGENT_VERSION;
    return KeyEvalResult::OK;
  }
  if (key == "agent.variant") {
    out_value = "2";
    return KeyEvalResult::OK;
  }
  if (key == "agent.hostname") {
    out_value = this->hostname_;
    return KeyEvalResult::OK;
  }
  if (key == "agent.hostmetadata") {
    out_value = this->host_metadata_;
    return KeyEvalResult::OK;
  }
  if (key == "system.uptime") {
    out_value = std::to_string(esp_timer_get_time() / 1000000);
    return KeyEvalResult::OK;
  }
  if (key == "agent.discovery" || key.rfind("agent.discovery[", 0) == 0) {
    if (!this->discovery_enabled_) {
      out_error = "Unsupported item key.";
      return KeyEvalResult::UNSUPPORTED;
    }
    SizeCounter counter;
    write_discovery_json(counter, this->entities_);
    if (!memory_available(counter.size + 1)) {
      ESP_LOGE(TAG, "Not enough memory for %zu bytes of discovery data", counter.size);
      out_error = VALUE_TOO_LARGE;
      return KeyEvalResult::UNSUPPORTED;
    }
    out_value.reserve(counter.size);
    write_discovery_json(out_value, this->entities_);
    return KeyEvalResult::OK;
  }

  if (this->snapshot_mutex_ != nullptr &&
      xSemaphoreTake(this->snapshot_mutex_, pdMS_TO_TICKS(50)) == pdTRUE) {
    const std::string lookup_key = this->unwrap_key_(key);
    for (const auto &snap : this->snapshots_) {
      if (snap.key == lookup_key) {
        bool ok = snap.has_state;
        const bool fits = memory_available(snap.value.size() + 1);
        if (ok && fits)
          out_value = snap.value;
        xSemaphoreGive(this->snapshot_mutex_);
        if (ok && !fits) {
          out_error = VALUE_TOO_LARGE;
          return KeyEvalResult::UNSUPPORTED;
        }
        if (!ok) {
          out_error = "Sensor state is not yet available.";
          return KeyEvalResult::UNAVAILABLE;
        }
        return KeyEvalResult::OK;
      }
    }
    xSemaphoreGive(this->snapshot_mutex_);
  }

  out_error = "Unsupported item key.";
  return KeyEvalResult::UNSUPPORTED;
}

void ZabbixAgent2Component::network_task_trampoline_(void *arg) {
  static_cast<ZabbixAgent2Component *>(arg)->network_task_loop_();
}

void ZabbixAgent2Component::network_task_loop_() {
  while (true) {
    if (!network::is_connected()) {
      this->close_passive_listener_();
      vTaskDelay(pdMS_TO_TICKS(250));
      continue;
    }

    if (!this->allowed_servers_.empty()) {
      if (this->ensure_passive_listener_() && this->listen_fd_ >= 0) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(this->listen_fd_, &rfds);
        struct timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 100000;
        int sel = ::select(this->listen_fd_ + 1, &rfds, nullptr, nullptr, &tv);
        if (sel > 0 && FD_ISSET(this->listen_fd_, &rfds)) {
          struct sockaddr_in client_addr{};
          socklen_t addr_len = sizeof(client_addr);
          int client_fd =
              ::accept(this->listen_fd_, reinterpret_cast<struct sockaddr *>(&client_addr),
                       &addr_len);
          if (client_fd >= 0) {
            uint32_t peer_ip = ntohl(client_addr.sin_addr.s_addr);
            if (!this->is_peer_allowed_(peer_ip)) {
              char ipbuf[16];
              inet_ntop(AF_INET, &client_addr.sin_addr, ipbuf, sizeof(ipbuf));
              ESP_LOGW(TAG, "Rejected passive connection from unauthorized IP %s", ipbuf);
              ::close(client_fd);
            } else if (this->passive_slots_ != nullptr &&
                       xSemaphoreTake(this->passive_slots_, 0) == pdTRUE) {
              auto *ctx = new (std::nothrow) PassiveTaskCtx{this, client_fd};
              if (ctx != nullptr &&
                  xTaskCreatePinnedToCore(&ZabbixAgent2Component::passive_client_trampoline_,
                                          "zbx_passive", 10240, ctx, NETWORK_TASK_PRIORITY, nullptr,
                                          network_task_core()) == pdPASS) {
                // Running in its own task; ctx freed by the trampoline.
              } else {
                delete ctx;
                xSemaphoreGive(this->passive_slots_);
                this->handle_passive_client_(client_fd);
              }
            } else if (this->passive_slots_ == nullptr) {
              this->handle_passive_client_(client_fd);
            } else {
              ESP_LOGW(TAG, "Too many concurrent passive connections; rejecting");
              ::close(client_fd);
            }
          }
        }
      } else {
        vTaskDelay(pdMS_TO_TICKS(100));
      }
    } else {
      vTaskDelay(pdMS_TO_TICKS(100));
    }

    int64_t now_ms = now_ms_();
    this->process_active_clusters_(now_ms);
  }
}

bool ZabbixAgent2Component::ensure_passive_listener_() {
  if (this->listen_fd_ >= 0)
    return true;

  int fd = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (fd < 0) {
    ESP_LOGW(TAG, "socket() failed: errno %d", errno);
    return false;
  }

  int yes = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

  struct sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(this->listen_port_);
  if (!this->listen_ip_.empty()) {
    if (::inet_pton(AF_INET, this->listen_ip_.c_str(), &addr.sin_addr) != 1) {
      ESP_LOGE(TAG, "Invalid listen_ip address: %s", this->listen_ip_.c_str());
      ::close(fd);
      return false;
    }
  } else {
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
  }

  if (::bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) != 0) {
    ESP_LOGW(TAG, "bind(port=%u) failed: errno %d", this->listen_port_, errno);
    ::close(fd);
    return false;
  }

  if (::listen(fd, 4) != 0) {
    ESP_LOGW(TAG, "listen() failed: errno %d", errno);
    ::close(fd);
    return false;
  }

  int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags >= 0) {
    ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  }

  this->listen_fd_ = fd;
  ESP_LOGI(TAG, "Passive Zabbix Agent 2 listening on port %u", this->listen_port_);
  return true;
}

void ZabbixAgent2Component::close_passive_listener_() {
  if (this->listen_fd_ >= 0) {
    ::close(this->listen_fd_);
    this->listen_fd_ = -1;
  }
}

bool ZabbixAgent2Component::is_peer_allowed_(uint32_t peer_ip_host_order) const {
  if (this->allowed_servers_.empty())
    return false;

  for (const auto &entry : this->allowed_servers_) {
    if (entry.is_cidr_or_ip) {
      if ((peer_ip_host_order & entry.mask) == entry.network)
        return true;
    } else {
      struct addrinfo hints{};
      hints.ai_family = AF_INET;
      hints.ai_socktype = SOCK_STREAM;
      struct addrinfo *res = nullptr;
      if (::getaddrinfo(entry.raw.c_str(), nullptr, &hints, &res) == 0 && res != nullptr) {
        for (struct addrinfo *p = res; p != nullptr; p = p->ai_next) {
          auto *sin = reinterpret_cast<struct sockaddr_in *>(p->ai_addr);
          if (ntohl(sin->sin_addr.s_addr) == peer_ip_host_order) {
            ::freeaddrinfo(res);
            return true;
          }
        }
        ::freeaddrinfo(res);
      }
    }
  }
  return false;
}

void ZabbixAgent2Component::passive_client_trampoline_(void *arg) {
  auto *ctx = static_cast<PassiveTaskCtx *>(arg);
  ZabbixAgent2Component *self = ctx->self;
  int fd = ctx->fd;
  delete ctx;
  self->handle_passive_client_(fd);
  if (self->passive_slots_ != nullptr)
    xSemaphoreGive(self->passive_slots_);
  vTaskDelete(nullptr);
}

void ZabbixAgent2Component::handle_passive_client_(int client_fd) {
  int nodelay = 1;
  ::setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));

  TlsConnection conn;
  if (!this->tls_.accept_server(client_fd, this->timeout_ms_, conn)) {
    this->tls_.close_connection(conn);
    return;
  }

  std::string req_json;
  if (!this->read_zbx_packet_(conn, req_json)) {
    this->tls_.close_connection(conn);
    return;
  }

  std::vector<std::string> requested_keys;
  bool valid_req = json::parse_json(req_json, [&](JsonObject root) -> bool {
    const char *req_type = root["request"].as<const char *>();
    if (req_type == nullptr || std::strcmp(req_type, "passive checks") != 0)
      return false;
    JsonArray data = root["data"].as<JsonArray>();
    if (data.isNull())
      return false;
    for (JsonObject item : data) {
      const char *k = item["key"].as<const char *>();
      requested_keys.emplace_back(k != nullptr ? k : "");
    }
    return true;
  });

  if (!valid_req) {
    ESP_LOGW(TAG, "Invalid passive checks JSON request");
    this->tls_.close_connection(conn);
    return;
  }

  this->refresh_pollers_for_keys_(requested_keys);

  struct PassiveResult {
    std::string text;
    bool ok;
  };
  std::vector<PassiveResult> results;
  results.reserve(requested_keys.size());
  for (const auto &k : requested_keys) {
    std::string val;
    std::string err;
    const bool ok = this->eval_key_(k, val, err) == KeyEvalResult::OK;
    results.push_back({std::move(ok ? val : err), ok});
  }

  JsonPacket response;
  auto write_response = [&](auto &out) {
    out += "{\"version\":";
    append_json_string(out, ZABBIX_AGENT_VERSION);
    out += ",\"variant\":";
    out += std::to_string(ZABBIX_AGENT_VARIANT);
    out += ",\"data\":[";
    for (size_t i = 0; i < results.size(); ++i) {
      if (i != 0)
        out += ',';
      out += results[i].ok ? "{\"value\":" : "{\"error\":";
      append_json_string(out, results[i].text);
      out += '}';
    }
    out += "]}";
  };
  JsonResult result = build_json_packet(response, write_response);
  if (result != JsonResult::OK) {
    ESP_LOGE(TAG, "Passive check response is too large to send");
    for (auto &entry : results)
      entry = {VALUE_TOO_LARGE, false};
    result = build_json_packet(response, write_response);
  }

  if (result == JsonResult::OK)
    this->write_zbx_packet_(conn, response.view());
  this->tls_.close_connection(conn);
}

int ZabbixAgent2Component::connect_tcp_(const std::string &host, uint16_t port,
                                        uint32_t timeout_ms) {
  char port_str[8];
  std::snprintf(port_str, sizeof(port_str), "%u", port);

  struct addrinfo hints{};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;

  struct addrinfo *res = nullptr;
  int gai = ::getaddrinfo(host.c_str(), port_str, &hints, &res);
  if (gai != 0 || res == nullptr) {
    ESP_LOGW(TAG, "DNS lookup failed for %s:%u (%d)", host.c_str(), port, gai);
    return -1;
  }

  int fd = -1;
  for (struct addrinfo *p = res; p != nullptr; p = p->ai_next) {
    fd = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
    if (fd < 0)
      continue;

    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
      ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }

    if (!this->source_ip_.empty()) {
      struct sockaddr_in src_addr{};
      src_addr.sin_family = AF_INET;
      src_addr.sin_port = 0;
      if (::inet_pton(AF_INET, this->source_ip_.c_str(), &src_addr.sin_addr) != 1 ||
          ::bind(fd, reinterpret_cast<struct sockaddr *>(&src_addr), sizeof(src_addr)) != 0) {
        ESP_LOGW(TAG, "bind(source_ip=%s) failed: errno %d", this->source_ip_.c_str(), errno);
        ::close(fd);
        fd = -1;
        continue;
      }
    }

    int rc = ::connect(fd, p->ai_addr, p->ai_addrlen);
    if (rc < 0 && errno != EINPROGRESS) {
      ::close(fd);
      fd = -1;
      continue;
    }

    if (rc != 0) {
      fd_set wfds;
      FD_ZERO(&wfds);
      FD_SET(fd, &wfds);
      struct timeval tv{};
      tv.tv_sec = static_cast<time_t>(timeout_ms / 1000);
      tv.tv_usec = static_cast<suseconds_t>((timeout_ms % 1000) * 1000);
      int sel = ::select(fd + 1, nullptr, &wfds, nullptr, &tv);
      if (sel <= 0) {
        ::close(fd);
        fd = -1;
        continue;
      }
      int so_err = 0;
      socklen_t slen = sizeof(so_err);
      if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
        ::close(fd);
        fd = -1;
        continue;
      }
    }

    int nodelay = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    break;
  }

  ::freeaddrinfo(res);
  return fd;
}

bool ZabbixAgent2Component::write_zbx_packet_(TlsConnection &conn, std::string_view json_payload,
                                              int64_t deadline_ms) {
  uint32_t len = static_cast<uint32_t>(json_payload.size());
  uint8_t header[13];
  header[0] = 'Z';
  header[1] = 'B';
  header[2] = 'X';
  header[3] = 'D';
  header[4] = 0x01;
  header[5] = static_cast<uint8_t>(len & 0xFF);
  header[6] = static_cast<uint8_t>((len >> 8) & 0xFF);
  header[7] = static_cast<uint8_t>((len >> 16) & 0xFF);
  header[8] = static_cast<uint8_t>((len >> 24) & 0xFF);
  header[9] = 0;
  header[10] = 0;
  header[11] = 0;
  header[12] = 0;

  auto remaining_ms = [&]() -> uint32_t {
    if (deadline_ms == 0)
      return this->timeout_ms_;
    int64_t remaining = deadline_ms - now_ms_();
    return remaining > 0 ? static_cast<uint32_t>(std::min<int64_t>(remaining, this->timeout_ms_)) : 0;
  };
  uint32_t timeout = remaining_ms();
  if (timeout == 0 || !this->tls_.write_all(conn, header, sizeof(header), timeout))
    return false;
  timeout = remaining_ms();
  if (timeout == 0)
    return false;
  if (len > 0 && !this->tls_.write_all(
                     conn, reinterpret_cast<const uint8_t *>(json_payload.data()), len,
                     timeout)) {
    return false;
  }
  return true;
}

bool ZabbixAgent2Component::read_zbx_packet_(TlsConnection &conn, std::string &json_payload) {
  uint8_t header[13];
  if (!this->tls_.read_exact(conn, header, sizeof(header), this->timeout_ms_))
    return false;

  if (header[0] != 'Z' || header[1] != 'B' || header[2] != 'X' || header[3] != 'D') {
    ESP_LOGW(TAG, "Invalid ZBX header magic");
    return false;
  }

  uint8_t flags = header[4];
  if ((flags & 0x01) == 0 || (flags & 0x02) != 0) {
    ESP_LOGW(TAG, "Unsupported ZBX packet flags: 0x%02x", flags);
    return false;
  }

  uint64_t datalen = 0;
  if ((flags & 0x04) != 0) {
    uint8_t extra[8];
    if (!this->tls_.read_exact(conn, extra, sizeof(extra), this->timeout_ms_))
      return false;
    for (int i = 0; i < 8; ++i) {
      datalen |= static_cast<uint64_t>(header[5 + i]) << (i * 8);
    }
  } else {
    datalen = static_cast<uint64_t>(header[5]) | (static_cast<uint64_t>(header[6]) << 8) |
              (static_cast<uint64_t>(header[7]) << 16) |
              (static_cast<uint64_t>(header[8]) << 24);
  }

  if (datalen == 0 || datalen > MAX_ZBX_PACKET_SIZE) {
    ESP_LOGW(TAG, "ZBX packet size out of bounds: %llu", static_cast<unsigned long long>(datalen));
    return false;
  }

  size_t free_heap = heap_caps_get_free_size(MALLOC_CAP_8BIT);
  if (datalen > free_heap / 2) {
    ESP_LOGE(TAG, "ZBX packet too large: %llu bytes (free heap %u)",
             static_cast<unsigned long long>(datalen), static_cast<unsigned>(free_heap));
    return false;
  }

  json_payload.resize(static_cast<size_t>(datalen));
  return this->tls_.read_exact(conn, reinterpret_cast<uint8_t *>(json_payload.data()),
                               static_cast<size_t>(datalen), this->timeout_ms_);
}

bool ZabbixAgent2Component::send_zbx_request_(const ServerEndpoint &ep,
                                              std::string_view json_payload,
                                              std::string &json_response,
                                              bool expect_response, int64_t deadline_ms,
                                              bool *write_started) {
  auto remaining_ms = [&]() -> uint32_t {
    if (deadline_ms == 0)
      return this->timeout_ms_;
    int64_t remaining = deadline_ms - now_ms_();
    return remaining > 0 ? static_cast<uint32_t>(std::min<int64_t>(remaining, this->timeout_ms_)) : 0;
  };
  if (write_started != nullptr)
    *write_started = false;
  uint32_t timeout = remaining_ms();
  if (timeout == 0)
    return false;
  int fd = this->connect_tcp_(ep.host, ep.port, timeout);
  if (fd < 0)
    return false;

  TlsConnection conn;
  timeout = remaining_ms();
  if (timeout == 0) {
    ::close(fd);
    return false;
  }
  if (!this->tls_.connect_client(fd, ep.host, timeout, conn)) {
    this->tls_.close_connection(conn);
    return false;
  }

  if (remaining_ms() == 0) {
    this->tls_.close_connection(conn);
    return false;
  }
  if (write_started != nullptr)
    *write_started = true;
  bool ok = this->write_zbx_packet_(conn, json_payload, deadline_ms);
  if (ok && expect_response)
    ok = this->read_zbx_packet_(conn, json_response);
  this->tls_.close_connection(conn);
  return ok;
}

bool ZabbixAgent2Component::send_to_cluster_(ActiveServerCluster &cluster,
                                             std::string_view json_payload,
                                             std::string &json_response,
                                             bool expect_response, int64_t deadline_ms) {
  if (cluster.nodes.empty())
    return false;

  size_t count = cluster.nodes.size();
  for (size_t attempt = 0; attempt < count; ++attempt) {
    size_t idx = (cluster.active_node_idx + attempt) % count;
    int64_t attempt_deadline = deadline_ms;
    if (deadline_ms != 0 && attempt + 1 < count) {
      int64_t now = now_ms_();
      if (now >= deadline_ms)
        return false;
      attempt_deadline = now + std::max<int64_t>(1, (deadline_ms - now) / (count - attempt));
    }
    bool write_started = false;
    if (this->send_zbx_request_(cluster.nodes[idx], json_payload, json_response,
                                expect_response, attempt_deadline, &write_started)) {
      if (attempt > 0) {
        ESP_LOGI(TAG, "Cluster failover switched to %s:%u", cluster.nodes[idx].host.c_str(),
                 cluster.nodes[idx].port);
        cluster.active_node_idx = idx;
      }
      if (expect_response) {
        std::string redirect_addr;
        uint64_t revision = 0;
        bool reset = false;
        if (this->parse_redirect_(json_response, redirect_addr, revision, reset)) {
          if (reset) {
            cluster.active_node_idx = 0;
            cluster.redirect_revision = 0;
            ESP_LOGI(TAG, "Redirect reset to %s:%u", cluster.nodes[0].host.c_str(),
                     cluster.nodes[0].port);
          } else if (cluster.redirect_revision == 0 || revision >= cluster.redirect_revision) {
            ServerEndpoint new_ep;
            if (parse_endpoint_(redirect_addr, 10051, new_ep)) {
              cluster.redirect_revision = revision;
              size_t existing = cluster.nodes.size();
              for (size_t i = 0; i < cluster.nodes.size(); ++i) {
                if (cluster.nodes[i].host == new_ep.host &&
                    cluster.nodes[i].port == new_ep.port) {
                  existing = i;
                  break;
                }
              }
              if (existing == cluster.nodes.size())
                cluster.nodes.push_back(new_ep);
              cluster.active_node_idx = existing;
              ESP_LOGI(TAG, "Redirected to %s:%u (rev %llu)", new_ep.host.c_str(), new_ep.port,
                       static_cast<unsigned long long>(revision));
            }
          }
          std::string retry_response;
          if (this->send_zbx_request_(cluster.nodes[cluster.active_node_idx], json_payload,
                                      retry_response, expect_response, deadline_ms)) {
            json_response = retry_response;
            return true;
          }
          return false;
        }
      }
      return true;
    }
    if (deadline_ms != 0 && write_started)
      return false;
  }
  return false;
}

bool ZabbixAgent2Component::parse_redirect_(const std::string &json_response, std::string &addr,
                                            uint64_t &revision, bool &reset) {
  bool found = false;
  json::parse_json(json_response, [&](JsonObject root) -> bool {
    const char *resp = root["response"].as<const char *>();
    if (resp == nullptr || std::strcmp(resp, "failed") != 0)
      return true;
    JsonObject redir = root["redirect"].as<JsonObject>();
    if (redir.isNull())
      return true;
    reset = redir["reset"] | false;
    const char *addr_c = redir["address"].as<const char *>();
    if (addr_c != nullptr && *addr_c != '\0') {
      addr = addr_c;
      revision = redir["revision"] | static_cast<uint64_t>(0);
      found = true;
    } else if (reset) {
      found = true;
    }
    return true;
  });
  return found;
}

void ZabbixAgent2Component::process_active_clusters_(int64_t now_ms) {
  for (auto &cluster : this->clusters_) {
    if (now_ms >= cluster.next_refresh_ms) {
      this->refresh_active_checks_(cluster, now_ms);
    }

    std::vector<ActiveItem *> due_items;
    std::vector<std::string> due_keys;
    for (auto &item : cluster.items) {
      if (item.delay_ms <= 0)
        continue;
      if (now_ms >= item.next_run_ms) {
        item.next_run_ms += item.delay_ms;
        if (item.next_run_ms <= now_ms) {
          item.next_run_ms = now_ms + item.delay_ms;
        }
        due_items.push_back(&item);
        due_keys.push_back(item.key);
      }
    }

    if (!due_items.empty()) {
      this->refresh_pollers_for_keys_(due_keys);

      for (ActiveItem *item : due_items) {
        std::string val;
        std::string err;
        KeyEvalResult res = this->eval_key_(item->key, val, err);
        if (res == KeyEvalResult::UNAVAILABLE) {
          continue;
        }

        BufferedAgentValue bv;
        bv.id = cluster.next_value_id++;
        bv.itemid = item->itemid;
        if (res == KeyEvalResult::OK) {
          bv.value = std::move(val);
          bv.state = 0;
        } else {
          bv.value = std::move(err);
          bv.state = 1;
        }
        capture_timestamp_if_synced_(bv.clock, bv.ns);

        if (cluster.buffer.size() >= this->buffer_size_) {
          cluster.buffer.pop_front();
        }
        cluster.buffer.push_back(std::move(bv));
      }
    }

    bool half_full = cluster.buffer.size() >= (this->buffer_size_ / 2);
    bool time_due =
        (now_ms - cluster.last_flush_ms) >= static_cast<int64_t>(this->buffer_send_ms_);
    if (!cluster.buffer.empty() && (half_full || time_due) &&
        now_ms >= cluster.next_retry_flush_ms) {
      this->flush_active_buffer_(cluster, now_ms);
    }

    if (this->heartbeat_frequency_ms_ > 0 && now_ms >= cluster.next_heartbeat_ms) {
      this->send_heartbeat_(cluster, now_ms);
    }
  }
}

void ZabbixAgent2Component::refresh_active_checks_(ActiveServerCluster &cluster, int64_t now_ms) {
  auto req_buf = json::build_json([&](JsonObject root) {
    root["request"] = "active checks";
    root["host"] = this->hostname_;
    if (!this->host_metadata_.empty())
      root["host_metadata"] = this->host_metadata_;
    if (!this->host_interface_.empty())
      root["interface"] = this->host_interface_;
    if (!this->listen_ip_.empty())
      root["ip"] = this->listen_ip_;
    if (!this->allowed_servers_.empty() && this->listen_port_ != 10050)
      root["port"] = this->listen_port_;
    root["version"] = ZABBIX_AGENT_VERSION;
    root["variant"] = ZABBIX_AGENT_VARIANT;
    root["config_revision"] = cluster.config_revision;
    root["session"] = this->session_id_;
  });

  auto schedule_retry = [&]() -> int64_t {
    int64_t delay = cluster.refresh_retry_ms == 0
                        ? 2000
                        : std::min<int64_t>(cluster.refresh_retry_ms * 2, 60000);
    cluster.refresh_retry_ms = delay;
    // Count from the end of the attempt; a timeout can outlast the whole delay.
    cluster.next_refresh_ms = now_ms_() + delay;
    return delay;
  };

  std::string resp_str;
  if (!this->send_to_cluster_(cluster, std::string(req_buf.c_str()), resp_str)) {
    int64_t delay = schedule_retry();
    ESP_LOGW(TAG, "Failed to request active checks; retrying in %us",
             static_cast<unsigned>(delay / 1000));
    return;
  }

  bool ok = false;
  std::string info;
  std::string upload;
  uint64_t new_rev = cluster.config_revision;
  bool has_data = false;
  std::vector<ActiveItem> parsed_items;

  json::parse_json(resp_str, [&](JsonObject root) -> bool {
    const char *resp = root["response"].as<const char *>();
    if (resp != nullptr && std::strcmp(resp, "success") == 0) {
      ok = true;
    }
    const char *info_c = root["info"].as<const char *>();
    if (info_c != nullptr)
      info = info_c;
    const char *upload_c = root["upload"].as<const char *>();
    if (upload_c != nullptr)
      upload = upload_c;
    if (!root["config_revision"].isNull()) {
      new_rev = root["config_revision"] | cluster.config_revision;
    }
    JsonArray data = root["data"].as<JsonArray>();
    if (!data.isNull()) {
      has_data = true;
      for (JsonObject entry : data) {
        const char *k = entry["key"].as<const char *>();
        uint64_t itemid = entry["itemid"] | static_cast<uint64_t>(0);
        if (k == nullptr || itemid == 0)
          continue;

        std::string delay_str;
        if (entry["delay"].is<const char *>()) {
          delay_str = entry["delay"].as<const char *>();
        } else {
          delay_str = std::to_string(entry["delay"] | 60);
        }

        ActiveItem item;
        item.itemid = itemid;
        item.key = k;
        item.delay_ms = parse_zbx_delay_ms_(delay_str);
        item.next_run_ms = now_ms;
        parsed_items.push_back(std::move(item));
      }
    }
    return true;
  });

  if (!ok) {
    if (info.find("not found") != std::string::npos) {
      if (info.find("host [" + this->hostname_ + "] not found") != std::string::npos &&
          this->sender_mutex_ != nullptr &&
          xSemaphoreTake(this->sender_mutex_, portMAX_DELAY) == pdTRUE) {
        cluster.host_missing = true;
        xSemaphoreGive(this->sender_mutex_);
      }
      ESP_LOGW(TAG, "Host [%s] not found on server; clearing active checks and re-registering",
               this->hostname_.c_str());
    } else {
      ESP_LOGW(TAG, "Active checks request rejected: %s",
               info.empty() ? "unknown error" : info.c_str());
    }
    cluster.config_revision = 0;
    cluster.items.clear();
    cluster.buffer.clear();
    cluster.upload_enabled = false;
    schedule_retry();
    return;
  } else {
    if (!has_data && cluster.config_revision == 0) {
      ESP_LOGW(TAG, "Active checks response missing data array; retrying");
      cluster.upload_enabled = false;
      schedule_retry();
      return;
    }
    if (this->sender_mutex_ != nullptr &&
        xSemaphoreTake(this->sender_mutex_, portMAX_DELAY) == pdTRUE) {
      cluster.host_missing = false;
      xSemaphoreGive(this->sender_mutex_);
    }
    cluster.refresh_retry_ms = 0;
    cluster.upload_enabled = upload != "disabled";
    cluster.config_revision = new_rev;
    if (has_data) {
      for (auto &ni : parsed_items) {
        for (const auto &oi : cluster.items) {
          if (oi.itemid == ni.itemid && oi.key == ni.key && oi.delay_ms == ni.delay_ms) {
            ni.next_run_ms = oi.next_run_ms;
            break;
          }
        }
      }
      cluster.items = std::move(parsed_items);
      ESP_LOGI(TAG, "Active checks updated: %zu items (rev %llu)", cluster.items.size(),
               static_cast<unsigned long long>(cluster.config_revision));
    }
  }

  cluster.next_refresh_ms = now_ms + static_cast<int64_t>(this->refresh_active_checks_ms_);
}

void ZabbixAgent2Component::flush_active_buffer_(ActiveServerCluster &cluster, int64_t now_ms) {
  if (!cluster.upload_enabled)
    return;

  auto schedule_flush_retry = [&]() -> int64_t {
    int64_t delay = cluster.flush_retry_ms == 0
                        ? 2000
                        : std::min<int64_t>(cluster.flush_retry_ms * 2, 60000);
    cluster.flush_retry_ms = delay;
    cluster.next_retry_flush_ms = now_ms_() + delay;
    return delay;
  };
  size_t batch_count = 0;
  size_t estimated_size = 256;
  for (const auto &bv : cluster.buffer) {
    if (batch_count >= 25)
      break;
    size_t entry_size = bv.value.size() * 2 + 160;
    if (batch_count > 0 && estimated_size + entry_size > 4096)
      break;
    estimated_size += entry_size;
    batch_count++;
  }
  if (batch_count == 0)
    return;

  JsonPacket request;
  while (true) {
    const JsonResult result = build_json_packet(request, [&](auto &out) {
      out += "{\"request\":\"agent data\",\"session\":";
      append_json_string(out, this->session_id_);
      out += ",\"host\":";
      append_json_string(out, this->hostname_);
      out += ",\"version\":";
      append_json_string(out, ZABBIX_AGENT_VERSION);
      out += ",\"variant\":";
      out += std::to_string(ZABBIX_AGENT_VARIANT);
      out += ",\"data\":[";
      for (size_t i = 0; i < batch_count; ++i) {
        const auto &bv = cluster.buffer[i];
        out += i == 0 ? "{\"id\":" : ",{\"id\":";
        out += std::to_string(bv.id);
        out += ",\"itemid\":";
        out += std::to_string(bv.itemid);
        out += ",\"value\":";
        append_json_string(out, bv.value);
        if (bv.state != 0) {
          out += ",\"state\":";
          out += std::to_string(bv.state);
        }
        append_json_clock(out, bv.clock, bv.ns);
        out += '}';
      }
      out += "]}";
    });
    if (result == JsonResult::OK)
      break;
    if (batch_count > 1) {
      batch_count /= 2;
      continue;
    }
    auto &value = cluster.buffer.front();
    if (result == JsonResult::NO_MEMORY && ++cluster.build_failures < MAX_VALUE_BUILD_FAILURES) {
      int64_t delay = schedule_flush_retry();
      ESP_LOGW(TAG, "Not enough memory to send a value of %zu bytes; will retry in %us", value.value.size(),
               static_cast<unsigned>(delay / 1000));
      return;
    }
    cluster.build_failures = 0;
    if (value.state != 0 && value.value == VALUE_TOO_LARGE) {
      schedule_flush_retry();
      return;
    }
    // Report the item as unsupported, so that it cannot hold back the values behind it.
    ESP_LOGE(TAG, "Item %llu: value of %zu bytes is too large to send",
             static_cast<unsigned long long>(value.itemid), value.value.size());
    value.value = VALUE_TOO_LARGE;
    value.value.shrink_to_fit();
    value.state = 1;
  }
  cluster.build_failures = 0;

  std::string resp_str;
  if (this->send_to_cluster_(cluster, request.view(), resp_str)) {
    bool packet_ok = true;
    std::string info;
    json::parse_json(resp_str, [&](JsonObject root) -> bool {
      const char *resp_c = root["response"].as<const char *>();
      if (resp_c != nullptr && std::strcmp(resp_c, "success") != 0)
        packet_ok = false;
      const char *info_c = root["info"].as<const char *>();
      if (info_c != nullptr)
        info = info_c;
      const char *upload_c = root["upload"].as<const char *>();
      if (upload_c != nullptr && std::strcmp(upload_c, "disabled") == 0)
        cluster.upload_enabled = false;
      return true;
    });
    if (packet_ok) {
      for (size_t i = 0; i < batch_count; ++i) {
        cluster.buffer.pop_front();
      }
      cluster.last_flush_ms = now_ms;
      cluster.next_retry_flush_ms = 0;
      cluster.flush_retry_ms = 0;
    } else {
      int64_t delay = schedule_flush_retry();
      ESP_LOGW(TAG, "Server rejected agent data (%s); will retry in %us",
               info.empty() ? "unknown error" : info.c_str(), static_cast<unsigned>(delay / 1000));
    }
  } else {
    int64_t delay = schedule_flush_retry();
    ESP_LOGW(TAG, "Failed to flush %zu active check values; will retry in %us", batch_count,
             static_cast<unsigned>(delay / 1000));
  }
}

void ZabbixAgent2Component::send_heartbeat_(ActiveServerCluster &cluster, int64_t now_ms) {
  auto req_buf = json::build_json([&](JsonObject root) {
    root["request"] = "active check heartbeat";
    root["host"] = this->hostname_;
    root["heartbeat_freq"] = this->heartbeat_frequency_ms_ / 1000U;
    root["version"] = ZABBIX_AGENT_VERSION;
    root["variant"] = ZABBIX_AGENT_VARIANT;
  });

  std::string resp_str;
  if (!this->send_to_cluster_(cluster, std::string(req_buf.c_str()), resp_str, false)) {
    ESP_LOGD(TAG, "Active check heartbeat failed");
  }
  cluster.next_heartbeat_ms = now_ms + static_cast<int64_t>(this->heartbeat_frequency_ms_);
}

void ZabbixAgent2Component::sender_task_trampoline_(void *arg) {
  auto *ctx = static_cast<SenderTaskCtx *>(arg);
  auto *self = ctx->self;
  size_t cluster_index = ctx->cluster_index;
  delete ctx;
  self->sender_task_loop_(cluster_index);
  vTaskDelete(nullptr);
}

void ZabbixAgent2Component::sender_task_loop_(size_t c_idx) {
  const uint32_t bit = 1U << c_idx;
  auto &cluster = this->sender_clusters_[c_idx];

  vTaskDelay(pdMS_TO_TICKS(SENDER_BATCH_DELAY_MS));
  while (true) {
    std::vector<SenderQueueItem> batch;
    size_t expired = 0;
    size_t unavailable = 0;
    int64_t now_ms = now_ms_();
    bool connected = network::is_connected();
    xSemaphoreTake(this->sender_mutex_, portMAX_DELAY);
    int active_idx = this->sender_active_cluster_index_[c_idx];
    bool host_missing = active_idx >= 0 && this->clusters_[active_idx].host_missing;
    size_t estimated_size = 256;
    for (auto &it : this->sender_queue_) {
      if ((it.pending_cluster_mask & bit) == 0U)
        continue;
      if (now_ms - it.queued_ms >= SENDER_MAX_AGE_MS) {
        ++expired;
      } else if (!connected || (host_missing && it.host == this->hostname_)) {
        ++unavailable;
      } else {
        size_t entry_size = it.value.size() * 2 + it.key.size() + it.host.size() + 160;
        if (batch.size() >= 16 || (!batch.empty() && estimated_size + entry_size > 4096))
          break;
        estimated_size += entry_size;
        batch.push_back(it);
      }
      it.pending_cluster_mask &= ~bit;
    }
    this->sender_queue_.erase(
        std::remove_if(this->sender_queue_.begin(), this->sender_queue_.end(),
                       [](const SenderQueueItem &it) { return it.pending_cluster_mask == 0U; }),
        this->sender_queue_.end());
    if (batch.empty())
      this->sender_task_running_[c_idx] = false;
    xSemaphoreGive(this->sender_mutex_);

    if (expired != 0)
      ESP_LOGW(TAG, "Zabbix sender cluster %zu dropped %zu expired value(s)", c_idx, expired);
    if (unavailable != 0)
      ESP_LOGW(TAG, "Zabbix sender cluster %zu dropped %zu value(s): host or network unavailable",
               c_idx, unavailable);
    if (batch.empty())
      return;

    JsonPacket request;
    const JsonResult result = build_json_packet(request, [&](auto &out) {
      out += "{\"request\":\"sender data\",\"data\":[";
      for (size_t i = 0; i < batch.size(); ++i) {
        const auto &it = batch[i];
        out += i == 0 ? "{\"host\":" : ",{\"host\":";
        append_json_string(out, it.host);
        out += ",\"key\":";
        append_json_string(out, it.key);
        out += ",\"value\":";
        append_json_string(out, it.value);
        append_json_clock(out, it.clock, it.ns);
        out += '}';
      }
      out += "]}";
    });
    if (result != JsonResult::OK) {
      ESP_LOGE(TAG, "Zabbix sender cluster %zu dropped %zu value(s): too large to send", c_idx, batch.size());
      continue;
    }

    std::string resp_str;
    int64_t deadline_ms = batch.front().queued_ms + SENDER_MAX_AGE_MS;
    bool delivered = this->send_to_cluster_(cluster, request.view(), resp_str,
                                           true, deadline_ms);

    std::string info;
    bool success = false;
    if (delivered) {
      json::parse_json(resp_str, [&](JsonObject root) -> bool {
        const char *response = root["response"].as<const char *>();
        success = response != nullptr && std::strcmp(response, "success") == 0;
        const char *info_c = root["info"].as<const char *>();
        if (info_c != nullptr)
          info = info_c;
        return true;
      });
    }
    long processed_count = 0;
    long failed_count = 0;
    long total_count = 0;
    bool valid_counts = std::sscanf(info.c_str(), "processed: %ld; failed: %ld; total: %ld",
                                    &processed_count, &failed_count, &total_count) == 3 &&
                        total_count == static_cast<long>(batch.size()) &&
                        processed_count >= 0 && processed_count <= total_count &&
                        failed_count == total_count - processed_count;
    const auto &endpoint = cluster.nodes[cluster.active_node_idx];
    if (delivered && success && valid_counts && failed_count == 0) {
      ESP_LOGD(TAG, "Zabbix sender to %s:%u delivered %zu item(s): %s",
               endpoint.host.c_str(), endpoint.port, batch.size(), info.c_str());
    } else if (delivered && success && valid_counts) {
      ESP_LOGW(TAG, "Zabbix sender to %s:%u rejected %ld item(s); batch discarded: %s",
               endpoint.host.c_str(), endpoint.port, failed_count, info.c_str());
    } else if (delivered) {
      ESP_LOGW(TAG, "Zabbix sender to %s:%u returned an error or invalid response; "
                    "discarding %zu item(s): %s",
               endpoint.host.c_str(), endpoint.port, batch.size(),
               info.empty() ? "no details" : info.c_str());
    } else {
      ESP_LOGW(TAG, "Zabbix sender to %s:%u failed or expired; discarding %zu item(s)",
               endpoint.host.c_str(), endpoint.port, batch.size());
    }
  }
}

void ZabbixAgent2Component::dump_config() {
  auto tls_name = [](TlsMode mode) -> const char * {
    if (mode == TlsMode::PSK)
      return "psk";
    if (mode == TlsMode::CERT)
      return "cert";
    return "unencrypted";
  };

  ESP_LOGCONFIG(TAG, "Zabbix Agent 2:");
  ESP_LOGCONFIG(TAG, "  Version: %s (variant %d)", ZABBIX_AGENT_VERSION, ZABBIX_AGENT_VARIANT);
  ESP_LOGCONFIG(TAG, "  Hostname: %s", this->hostname_.c_str());
  if (!this->host_metadata_.empty()) {
    ESP_LOGCONFIG(TAG, "  HostMetadata: %s", this->host_metadata_.c_str());
  }
  if (!this->host_interface_.empty()) {
    ESP_LOGCONFIG(TAG, "  HostInterface: %s", this->host_interface_.c_str());
  }
  ESP_LOGCONFIG(TAG, "  TLSConnect: %s, TLSAccept: %s", tls_name(this->tls_.connect_mode()),
                tls_name(this->tls_.accept_mode()));
  if (this->tls_.connect_mode() == TlsMode::PSK || this->tls_.accept_mode() == TlsMode::PSK) {
    ESP_LOGCONFIG(TAG, "  TLSPSKIdentity: %s (%zu bytes)", this->tls_.psk_identity().c_str(),
                  this->tls_.psk_byte_length());
  }
  ESP_LOGCONFIG(TAG, "  Passive checks: %s (port %u)", YESNO(!this->allowed_servers_.empty()),
                this->listen_port_);
  for (const auto &srv : this->allowed_servers_) {
    ESP_LOGCONFIG(TAG, "  Server: %s", srv.raw.c_str());
  }
  for (size_t i = 0; i < this->clusters_.size(); ++i) {
    std::string nodes_str;
    for (size_t j = 0; j < this->clusters_[i].nodes.size(); ++j) {
      if (j > 0)
        nodes_str += "; ";
      nodes_str +=
          this->clusters_[i].nodes[j].host + ":" + std::to_string(this->clusters_[i].nodes[j].port);
    }
    ESP_LOGCONFIG(TAG, "  ServerActive[%zu]: %s", i, nodes_str.c_str());
  }
  for (size_t i = 0; i < this->sender_clusters_.size(); ++i) {
    std::string nodes_str;
    for (size_t j = 0; j < this->sender_clusters_[i].nodes.size(); ++j) {
      if (j > 0)
        nodes_str += "; ";
      nodes_str += this->sender_clusters_[i].nodes[j].host + ":" +
                   std::to_string(this->sender_clusters_[i].nodes[j].port);
    }
    ESP_LOGCONFIG(TAG, "  ServerSender[%zu]: %s", i, nodes_str.c_str());
  }
  ESP_LOGCONFIG(TAG, "  RefreshActiveChecks: %" PRIu32 "ms, Heartbeat: %" PRIu32 "ms",
                this->refresh_active_checks_ms_, this->heartbeat_frequency_ms_);
  ESP_LOGCONFIG(TAG, "  BufferSend: %" PRIu32 "ms, BufferSize: %zu", this->buffer_send_ms_,
                this->buffer_size_);
  ESP_LOGCONFIG(TAG, "  Bound Item Keys (%zu):", this->entities_.size());
  for (const auto &ent : this->entities_) {
    ESP_LOGCONFIG(TAG, "    - %s%s%s%s", ent.key.c_str(),
                  ent.poller != nullptr ? " (zabbix-scheduled poll)" : "",
                  ent.send_on_change ? " (send_on_change)" : "", ent.send_on_update ? " (send_on_update)" : "");
  }
}

}  // namespace esphome::zabbix_agent2