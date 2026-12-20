// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include "zabbix_tls.h"

#include "esphome/core/automation.h"
#include "esphome/core/component.h"
#include "esphome/core/defines.h"
#include "esphome/core/entity_base.h"

#ifdef USE_SENSOR
#include "esphome/components/sensor/sensor.h"
#endif
#ifdef USE_BINARY_SENSOR
#include "esphome/components/binary_sensor/binary_sensor.h"
#endif
#ifdef USE_TEXT_SENSOR
#include "esphome/components/text_sensor/text_sensor.h"
#endif
#ifdef USE_SWITCH
#include "esphome/components/switch/switch.h"
#endif
#ifdef USE_NUMBER
#include "esphome/components/number/number.h"
#endif
#ifdef USE_SELECT
#include "esphome/components/select/select.h"
#endif

#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <freertos/task.h>

#include <cstdint>
#include <deque>
#include <string>
#include <type_traits>
#include <vector>

namespace esphome::zabbix_agent2 {

static constexpr const char *ZABBIX_AGENT_VERSION = "8.0.0";
static constexpr int ZABBIX_AGENT_VARIANT = 2;

enum class EntityDomain : uint8_t {
  SENSOR = 0,
  BINARY_SENSOR,
  TEXT_SENSOR,
  SWITCH,
  NUMBER,
  SELECT,
};

struct BoundEntity {
  std::string key;
  EntityDomain domain;
  void *ptr{nullptr};
  EntityBase *base{nullptr};
  PollingComponent *poller{nullptr};
  std::string name;
  std::string description;
  bool has_description{false};
  uint32_t poll_interval_ms{0};
  bool send_on_change{false};
  bool send_on_update{false};
  bool update_via_callback{false};
  int8_t accuracy_decimals{-1};
  bool last_has_state{false};
  std::string last_value;
};

struct ItemSnapshot {
  std::string key;
  PollingComponent *poller{nullptr};
  bool has_state{false};
  std::string value;
};

struct AllowedCidr {
  std::string raw;
  bool is_cidr_or_ip{false};
  uint32_t network{0};
  uint32_t mask{0};
};

struct ServerEndpoint {
  std::string host;
  uint16_t port{10051};
};

struct ActiveItem {
  uint64_t itemid{0};
  std::string key;
  int64_t delay_ms{0};
  int64_t next_run_ms{0};
};

struct BufferedAgentValue {
  uint64_t id{0};
  uint64_t itemid{0};
  std::string value;
  uint8_t state{0};
  int64_t clock{0};
  int32_t ns{0};
};

struct ActiveServerCluster {
  std::vector<ServerEndpoint> nodes;
  size_t active_node_idx{0};
  uint64_t config_revision{0};
  uint64_t redirect_revision{0};
  uint64_t next_value_id{1};
  int64_t next_refresh_ms{0};
  int64_t refresh_retry_ms{0};
  int64_t next_heartbeat_ms{0};
  int64_t last_flush_ms{0};
  int64_t next_retry_flush_ms{0};
  int64_t flush_retry_ms{0};
  bool upload_enabled{true};
  bool host_missing{false};
  std::vector<ActiveItem> items;
  std::deque<BufferedAgentValue> buffer;
};

struct SenderQueueItem {
  std::string host;
  std::string key;
  std::string value;
  int64_t clock{0};
  int32_t ns{0};
  int64_t queued_ms{0};
  uint32_t pending_cluster_mask{0};
};

class ZabbixAgent2Component : public Component {
 public:
  void setup() override;
  void loop() override;
  void dump_config() override;
  float get_setup_priority() const override { return setup_priority::AFTER_WIFI; }

  void set_hostname(const std::string &hostname) { this->hostname_ = hostname; }
  const std::string &get_hostname() const { return this->hostname_; }
  void set_host_metadata(const std::string &meta) { this->host_metadata_ = meta; }
  void set_host_interface(const std::string &iface) { this->host_interface_ = iface; }

  void set_listen_ip(const std::string &ip) { this->listen_ip_ = ip; }
  void set_listen_port(uint16_t port) { this->listen_port_ = port; }
  void set_source_ip(const std::string &ip) { this->source_ip_ = ip; }
  void add_allowed_server(const std::string &entry);
  void add_server_active_cluster(const std::string &cluster_spec);
  void add_sender_cluster(const std::string &cluster_spec);

  void set_refresh_active_checks_ms(uint32_t ms) { this->refresh_active_checks_ms_ = ms; }
  void set_heartbeat_frequency_ms(uint32_t ms) { this->heartbeat_frequency_ms_ = ms; }
  void set_buffer_send_ms(uint32_t ms) { this->buffer_send_ms_ = ms; }
  void set_buffer_size(size_t sz) { this->buffer_size_ = sz; }
  void set_discovery_enabled(bool enabled) { this->discovery_enabled_ = enabled; }
  void set_timeout_ms(uint32_t ms) { this->timeout_ms_ = ms; }

  void set_tls_connect_mode(TlsMode mode) { this->tls_.set_connect_mode(mode); }
  void set_tls_accept_mode(TlsMode mode) { this->tls_.set_accept_mode(mode); }
  void set_psk(const std::string &identity, const std::string &hex_psk) {
    this->tls_.set_psk(identity, hex_psk);
  }
  void set_certificates(const std::string &ca, const std::string &cert, const std::string &key) {
    this->tls_.set_certificates(ca, cert, key);
  }
  void set_server_cert_issuer(const std::string &issuer) { this->server_cert_issuer_ = issuer; }
  void set_server_cert_subject(const std::string &subject) { this->server_cert_subject_ = subject; }

  template<typename T> void register_update_callback_(T *obj) {
    BoundEntity bound = this->entities_.back();
    bound.update_via_callback = true;
    this->entities_.back().update_via_callback = true;
    obj->add_on_state_callback([this, bound](auto &&...) {
      bool has_state = false;
      std::string value;
      this->read_entity_state_(bound, has_state, value);
      if (has_state)
        this->send_trapper("", bound.key, value);
    });
  }

#ifdef USE_SENSOR
  template<typename T, typename P = PollingComponent>
  void bind_sensor(const std::string &key, T *obj, bool send_on_change, bool send_on_update, int8_t decimals,
                   const std::string &name, const std::string &description, bool has_description,
                   P *poller_candidate = nullptr) {
    PollingComponent *poller = nullptr;
    if constexpr (std::is_convertible_v<T *, PollingComponent *>) {
      poller = static_cast<PollingComponent *>(obj);
    } else if constexpr (std::is_convertible_v<P *, PollingComponent *>) {
      if (poller_candidate != nullptr) {
        poller = static_cast<PollingComponent *>(poller_candidate);
      }
    }
    this->entities_.push_back(BoundEntity{key, EntityDomain::SENSOR,
                                           static_cast<sensor::Sensor *>(obj), static_cast<EntityBase *>(obj), poller, name, description, has_description,
                                           poller != nullptr ? poller->get_update_interval() : 0,
                                           send_on_change, send_on_update, false, decimals, false, ""});
    if (send_on_update)
      this->register_update_callback_(obj);
  }
#endif
#ifdef USE_BINARY_SENSOR
  template<typename T, typename P = PollingComponent>
  void bind_binary_sensor(const std::string &key, T *obj, bool send_on_change, bool send_on_update,
                          const std::string &name, const std::string &description, bool has_description,
                          P *poller_candidate = nullptr) {
    PollingComponent *poller = nullptr;
    if constexpr (std::is_convertible_v<T *, PollingComponent *>) {
      poller = static_cast<PollingComponent *>(obj);
    } else if constexpr (std::is_convertible_v<P *, PollingComponent *>) {
      if (poller_candidate != nullptr) {
        poller = static_cast<PollingComponent *>(poller_candidate);
      }
    }
    this->entities_.push_back(BoundEntity{key, EntityDomain::BINARY_SENSOR,
                                           static_cast<binary_sensor::BinarySensor *>(obj), static_cast<EntityBase *>(obj), poller, name, description, has_description,
                                           poller != nullptr ? poller->get_update_interval() : 0,
                                           send_on_change, send_on_update, false, -1, false, ""});
#ifdef USE_BINARY_SENSOR_RAW_CALLBACK
    if (send_on_update) {
      this->entities_.back().update_via_callback = true;
      obj->add_on_raw_state_callback([this, key](bool state) { this->send_trapper("", key, state ? "1" : "0"); });
    }
#endif
  }
#endif
#ifdef USE_TEXT_SENSOR
  template<typename T, typename P = PollingComponent>
  void bind_text_sensor(const std::string &key, T *obj, bool send_on_change, bool send_on_update,
                        const std::string &name, const std::string &description, bool has_description,
                        P *poller_candidate = nullptr) {
    PollingComponent *poller = nullptr;
    if constexpr (std::is_convertible_v<T *, PollingComponent *>) {
      poller = static_cast<PollingComponent *>(obj);
    } else if constexpr (std::is_convertible_v<P *, PollingComponent *>) {
      if (poller_candidate != nullptr) {
        poller = static_cast<PollingComponent *>(poller_candidate);
      }
    }
    this->entities_.push_back(BoundEntity{key, EntityDomain::TEXT_SENSOR,
                                           static_cast<text_sensor::TextSensor *>(obj), static_cast<EntityBase *>(obj), poller, name, description, has_description,
                                           poller != nullptr ? poller->get_update_interval() : 0,
                                           send_on_change, send_on_update, false, -1, false, ""});
    if (send_on_update)
      this->register_update_callback_(obj);
  }
#endif
#ifdef USE_SWITCH
  template<typename T, typename P = PollingComponent>
  void bind_switch(const std::string &key, T *obj, bool send_on_change, bool send_on_update,
                   const std::string &name, const std::string &description, bool has_description,
                   P *poller_candidate = nullptr) {
    PollingComponent *poller = nullptr;
    if constexpr (std::is_convertible_v<T *, PollingComponent *>) {
      poller = static_cast<PollingComponent *>(obj);
    } else if constexpr (std::is_convertible_v<P *, PollingComponent *>) {
      if (poller_candidate != nullptr) {
        poller = static_cast<PollingComponent *>(poller_candidate);
      }
    }
    this->entities_.push_back(BoundEntity{key, EntityDomain::SWITCH,
                                           static_cast<switch_::Switch *>(obj), static_cast<EntityBase *>(obj), poller, name, description, has_description,
                                           poller != nullptr ? poller->get_update_interval() : 0,
                                           send_on_change, send_on_update, false, -1, false, ""});
    if (send_on_update)
      this->register_update_callback_(obj);
  }
#endif
#ifdef USE_NUMBER
  template<typename T, typename P = PollingComponent>
  void bind_number(const std::string &key, T *obj, bool send_on_change, bool send_on_update, int8_t decimals,
                   const std::string &name, const std::string &description, bool has_description,
                   P *poller_candidate = nullptr) {
    PollingComponent *poller = nullptr;
    if constexpr (std::is_convertible_v<T *, PollingComponent *>) {
      poller = static_cast<PollingComponent *>(obj);
    } else if constexpr (std::is_convertible_v<P *, PollingComponent *>) {
      if (poller_candidate != nullptr) {
        poller = static_cast<PollingComponent *>(poller_candidate);
      }
    }
    this->entities_.push_back(BoundEntity{key, EntityDomain::NUMBER,
                                           static_cast<number::Number *>(obj), static_cast<EntityBase *>(obj), poller, name, description, has_description,
                                           poller != nullptr ? poller->get_update_interval() : 0,
                                           send_on_change, send_on_update, false, decimals, false, ""});
    if (send_on_update)
      this->register_update_callback_(obj);
  }
#endif
#ifdef USE_SELECT
  template<typename T, typename P = PollingComponent>
  void bind_select(const std::string &key, T *obj, bool send_on_change, bool send_on_update,
                   const std::string &name, const std::string &description, bool has_description,
                   P *poller_candidate = nullptr) {
    PollingComponent *poller = nullptr;
    if constexpr (std::is_convertible_v<T *, PollingComponent *>) {
      poller = static_cast<PollingComponent *>(obj);
    } else if constexpr (std::is_convertible_v<P *, PollingComponent *>) {
      if (poller_candidate != nullptr) {
        poller = static_cast<PollingComponent *>(poller_candidate);
      }
    }
    this->entities_.push_back(BoundEntity{key, EntityDomain::SELECT,
                                           static_cast<select::Select *>(obj), static_cast<EntityBase *>(obj), poller, name, description, has_description,
                                           poller != nullptr ? poller->get_update_interval() : 0,
                                           send_on_change, send_on_update, false, -1, false, ""});
    if (send_on_update)
      this->register_update_callback_(obj);
  }
#endif

  void send_trapper(const std::string &host, const std::string &key, const std::string &value);

 protected:
  static void network_task_trampoline_(void *arg);
  void network_task_loop_();
  static void sender_task_trampoline_(void *arg);
  void sender_task_loop_(size_t cluster_index);

  void sync_snapshots_from_entities_();
  bool read_entity_state_(const BoundEntity &ent, bool &has_state, std::string &out_value) const;
  void refresh_pollers_for_keys_(const std::vector<std::string> &keys);

  enum class KeyEvalResult : uint8_t {
    OK = 0,
    UNAVAILABLE = 1,
    UNSUPPORTED = 2,
  };
  KeyEvalResult eval_key_(const std::string &key, std::string &out_value, std::string &out_error);

  bool ensure_passive_listener_();
  void close_passive_listener_();
  bool is_peer_allowed_(uint32_t peer_ip_host_order) const;
  void handle_passive_client_(int client_fd);
  static void passive_client_trampoline_(void *arg);

  int connect_tcp_(const std::string &host, uint16_t port, uint32_t timeout_ms);
  bool send_zbx_request_(const ServerEndpoint &ep, const std::string &json_payload,
                         std::string &json_response, bool expect_response = true,
                         int64_t deadline_ms = 0, bool *write_started = nullptr);
  bool send_to_cluster_(ActiveServerCluster &cluster, const std::string &json_payload,
                        std::string &json_response, bool expect_response = true,
                        int64_t deadline_ms = 0);
  bool write_zbx_packet_(TlsConnection &conn, const std::string &json_payload,
                         int64_t deadline_ms = 0);
  bool read_zbx_packet_(TlsConnection &conn, std::string &json_payload);

  void process_active_clusters_(int64_t now_ms);
  void refresh_active_checks_(ActiveServerCluster &cluster, int64_t now_ms);
  void flush_active_buffer_(ActiveServerCluster &cluster, int64_t now_ms);
  void send_heartbeat_(ActiveServerCluster &cluster, int64_t now_ms);
  bool parse_redirect_(const std::string &json_response, std::string &addr, uint64_t &revision,
                       bool &reset);

  static bool parse_endpoint_(const std::string &str, uint16_t default_port, ServerEndpoint &out);
  static bool parse_cluster_spec_(const std::string &cluster_spec, ActiveServerCluster &cluster);
  static int64_t parse_zbx_delay_ms_(const std::string &delay_str);
  static int64_t now_ms_();
  std::string wrap_key_(const std::string &key) const;
  std::string unwrap_key_(const std::string &key) const;
  static void capture_timestamp_if_synced_(int64_t &clock_out, int32_t &ns_out);

  std::string hostname_;
  std::string host_metadata_;
  std::string host_interface_;
  std::string session_id_;

  std::string listen_ip_;
  std::string source_ip_;
  uint16_t listen_port_{10050};
  int listen_fd_{-1};
  SemaphoreHandle_t passive_slots_{nullptr};
  std::vector<AllowedCidr> allowed_servers_;

  std::vector<ActiveServerCluster> clusters_;
  std::vector<ActiveServerCluster> sender_clusters_;
  uint32_t refresh_active_checks_ms_{60000};
  uint32_t heartbeat_frequency_ms_{60000};
  uint32_t buffer_send_ms_{5000};
  size_t buffer_size_{1000};
  size_t sender_queue_size_{32};
  bool discovery_enabled_{false};
  uint32_t timeout_ms_{10000};

  ZabbixTlsTransport tls_;
  std::string server_cert_issuer_;
  std::string server_cert_subject_;

  std::vector<BoundEntity> entities_;
  std::vector<ItemSnapshot> snapshots_;
  SemaphoreHandle_t snapshot_mutex_{nullptr};
  bool pollers_initialized_{false};

  SemaphoreHandle_t refresh_mutex_{nullptr};
  SemaphoreHandle_t refresh_done_sem_{nullptr};
  std::vector<PollingComponent *> pending_pollers_;
  bool refresh_pending_{false};

  std::deque<SenderQueueItem> sender_queue_;
  std::vector<int> sender_active_cluster_index_;
  std::vector<bool> sender_task_running_;
  SemaphoreHandle_t sender_mutex_{nullptr};
  bool sender_no_dest_warned_{false};

  TaskHandle_t network_task_{nullptr};
};

template<typename... Ts> class ZabbixSendAction final : public Action<Ts...> {
 public:
  explicit ZabbixSendAction(ZabbixAgent2Component *parent) : parent_(parent) {}

  TEMPLATABLE_VALUE(std::string, key)
  TEMPLATABLE_VALUE(std::string, value)
  TEMPLATABLE_VALUE(std::string, host)

  void play(const Ts &...x) override {
    std::string k = this->key_.value(x...);
    std::string v = this->value_.value(x...);
    std::string h = this->host_.value(x...);
    this->parent_->send_trapper(h, k, v);
  }

 protected:
  ZabbixAgent2Component *parent_;
};

}  // namespace esphome::zabbix_agent2