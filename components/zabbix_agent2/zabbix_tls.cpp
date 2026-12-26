// SPDX-License-Identifier: AGPL-3.0-only

#include "zabbix_tls.h"

#include "esphome/core/log.h"

#include <cerrno>
#include <cstring>
#include <ctime>

#include <esp_heap_caps.h>
#include <esp_timer.h>
#include <lwip/sockets.h>
#include <sys/select.h>
#include <unistd.h>

#include <mbedtls/error.h>
#if __has_include(<mbedtls/net_sockets.h>)
#include <mbedtls/net_sockets.h>
#endif
#include <mbedtls/oid.h>

// Error codes from mbedtls/net_sockets.h.
#ifndef MBEDTLS_ERR_NET_INVALID_CONTEXT
#define MBEDTLS_ERR_NET_INVALID_CONTEXT -0x0045
#endif
#ifndef MBEDTLS_ERR_NET_RECV_FAILED
#define MBEDTLS_ERR_NET_RECV_FAILED -0x004C
#endif
#ifndef MBEDTLS_ERR_NET_SEND_FAILED
#define MBEDTLS_ERR_NET_SEND_FAILED -0x004E
#endif
#ifndef MBEDTLS_ERR_NET_CONN_RESET
#define MBEDTLS_ERR_NET_CONN_RESET -0x0050
#endif
#include <mbedtls/ssl_ciphersuites.h>
#if defined(MBEDTLS_PSA_CRYPTO_C) || __has_include(<psa/crypto.h>)
#include <psa/crypto.h>
#define ZBX_HAVE_PSA_CRYPTO_INIT 1
#endif

namespace esphome::zabbix_agent2 {

static const char *const TAG = "zabbix_agent2.tls";

class HandshakeGateGuard {
 public:
  explicit HandshakeGateGuard(SemaphoreHandle_t gate) : gate_(gate) {}
  ~HandshakeGateGuard() {
    if (xSemaphoreGive(this->gate_) != pdTRUE)
      ESP_LOGE(TAG, "Failed to release TLS handshake gate");
  }
  HandshakeGateGuard(const HandshakeGateGuard &) = delete;
  HandshakeGateGuard &operator=(const HandshakeGateGuard &) = delete;

 private:
  SemaphoreHandle_t gate_;
};

static bool acquire_handshake_gate(SemaphoreHandle_t gate, uint32_t timeout_ms) {
  if (gate == nullptr) {
    ESP_LOGE(TAG, "TLS handshake gate is unavailable");
    return false;
  }
  const uint64_t ticks = (static_cast<uint64_t>(timeout_ms) * configTICK_RATE_HZ + 999) / 1000;
  const TickType_t wait = static_cast<TickType_t>(ticks < portMAX_DELAY ? ticks : portMAX_DELAY - 1);
  if (xSemaphoreTake(gate, wait) != pdTRUE) {
    ESP_LOGW(TAG, "Timed out waiting for TLS handshake gate");
    return false;
  }
  return true;
}

static void log_mbedtls_err(const char *ctx, int err) {
  char buf[128];
  mbedtls_strerror(err, buf, sizeof(buf));
  ESP_LOGW(TAG, "%s failed: -0x%04x (%s)", ctx, static_cast<unsigned>(-err), buf);
}

// One TLS session needs about 42 KB. Without this wait, a poll, an active check and a sender value
// arriving together could leave the rest of the device without memory.
static constexpr size_t SESSION_MEMORY = 56 * 1024;

// Call with the handshake gate held. A device that never has this much memory free still gets
// one session at a time.
void ZabbixTlsTransport::open_session_(TlsConnection &conn) {
  while (this->open_sessions_ > 0 && heap_caps_get_free_size(MALLOC_CAP_8BIT) < SESSION_MEMORY &&
         esp_timer_get_time() < conn.deadline_us) {
    vTaskDelay(pdMS_TO_TICKS(20));
  }
  this->open_sessions_++;
  conn.has_session = true;
}

ZabbixTlsTransport::~ZabbixTlsTransport() {
  if (this->handshake_gate_ != nullptr) {
    vSemaphoreDelete(this->handshake_gate_);
    this->handshake_gate_ = nullptr;
  }
  if (!this->initialized_)
    return;
#ifdef MBEDTLS_SSL_TLS_C
  mbedtls_ssl_config_free(&this->client_conf_);
  if (this->server_enabled_) {
    mbedtls_ssl_config_free(&this->server_conf_);
  }
  mbedtls_x509_crt_free(&this->ca_cert_);
  mbedtls_x509_crt_free(&this->own_cert_);
  mbedtls_pk_free(&this->own_key_);
#if MBEDTLS_VERSION_MAJOR < 4
  mbedtls_ctr_drbg_free(&this->ctr_drbg_);
  mbedtls_entropy_free(&this->entropy_);
#endif
#endif
  this->initialized_ = false;
}

void ZabbixTlsTransport::set_psk(const std::string &identity, const std::string &hex_psk) {
  this->psk_identity_ = identity;
  this->psk_hex_ = hex_psk;
}

void ZabbixTlsTransport::set_certificates(const std::string &ca_pem,
                                          const std::string &cert_pem,
                                          const std::string &key_pem) {
  this->ca_pem_ = ca_pem;
  this->cert_pem_ = cert_pem;
  this->key_pem_ = key_pem;
}

void ZabbixTlsTransport::set_server_cert_constraints(const std::string &issuer,
                                                     const std::string &subject) {
  this->expected_issuer_ = issuer;
  this->expected_subject_ = subject;
}

bool ZabbixTlsTransport::parse_hex_psk_(const std::string &hex, std::vector<uint8_t> &out) {
  out.clear();
  if (hex.empty() || (hex.size() % 2) != 0)
    return false;
  out.reserve(hex.size() / 2);
  auto hex_val = [](char c) -> int {
    if (c >= '0' && c <= '9')
      return c - '0';
    if (c >= 'a' && c <= 'f')
      return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F')
      return 10 + (c - 'A');
    return -1;
  };
  for (size_t i = 0; i < hex.size(); i += 2) {
    int hi = hex_val(hex[i]);
    int lo = hex_val(hex[i + 1]);
    if (hi < 0 || lo < 0)
      return false;
    out.push_back(static_cast<uint8_t>((hi << 4) | lo));
  }
  return true;
}

bool ZabbixTlsTransport::init(bool enable_server) {
  this->server_enabled_ = enable_server;
  const bool client_tls = this->connect_mode_ != TlsMode::UNENCRYPTED;
  const bool server_tls = enable_server && this->accept_mode_ != TlsMode::UNENCRYPTED;
  if (!client_tls && !server_tls) {
    this->initialized_ = true;
    return true;
  }

#ifndef MBEDTLS_SSL_TLS_C
  ESP_LOGE(TAG, "TLS support is disabled in mbedTLS");
  return false;
#else
  // A semaphore avoids retaining an inherited priority throughout the handshake.
  this->handshake_gate_ = xSemaphoreCreateCounting(1, 1);
  if (this->handshake_gate_ == nullptr) {
    ESP_LOGE(TAG, "Failed to create TLS handshake gate");
    return false;
  }
#ifdef ZBX_HAVE_PSA_CRYPTO_INIT
  psa_status_t psa_ret = psa_crypto_init();
  if (psa_ret != PSA_SUCCESS) {
    ESP_LOGE(TAG, "psa_crypto_init failed: %d", static_cast<int>(psa_ret));
    return false;
  }
#endif

#if MBEDTLS_VERSION_MAJOR < 4
  mbedtls_entropy_init(&this->entropy_);
  mbedtls_ctr_drbg_init(&this->ctr_drbg_);
#endif
  mbedtls_ssl_config_init(&this->client_conf_);
  if (enable_server) {
    mbedtls_ssl_config_init(&this->server_conf_);
  }
  mbedtls_x509_crt_init(&this->ca_cert_);
  mbedtls_x509_crt_init(&this->own_cert_);
  mbedtls_pk_init(&this->own_key_);

#if MBEDTLS_VERSION_MAJOR < 4
  const char *pers = "esphome_zabbix_agent2";
  int ret = mbedtls_ctr_drbg_seed(&this->ctr_drbg_, mbedtls_entropy_func, &this->entropy_,
                                  reinterpret_cast<const unsigned char *>(pers), strlen(pers));
  if (ret != 0) {
    log_mbedtls_err("mbedtls_ctr_drbg_seed", ret);
    return false;
  }
#else
  int ret = 0;
#endif

  auto configure_common = [&](mbedtls_ssl_config &conf, int endpoint) -> bool {
    int rc = mbedtls_ssl_config_defaults(&conf, endpoint, MBEDTLS_SSL_TRANSPORT_STREAM,
                                         MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc != 0) {
      log_mbedtls_err("mbedtls_ssl_config_defaults", rc);
      return false;
    }
#if MBEDTLS_VERSION_MAJOR < 4
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &this->ctr_drbg_);
#endif
#if defined(MBEDTLS_SSL_SESSION_TICKETS) && defined(MBEDTLS_SSL_CLI_C)
    if (endpoint == MBEDTLS_SSL_IS_CLIENT) {
      // No session resumption: a ticket issued by one Zabbix trapper process
      // is rejected by another, aborting the handshake mid-flight.
      mbedtls_ssl_conf_session_tickets(&conf, MBEDTLS_SSL_SESSION_TICKETS_DISABLED);
    }
#endif
    return true;
  };

  if (client_tls && !configure_common(this->client_conf_, MBEDTLS_SSL_IS_CLIENT))
    return false;
  if (server_tls && !configure_common(this->server_conf_, MBEDTLS_SSL_IS_SERVER))
    return false;

  if (this->connect_mode_ == TlsMode::PSK || this->accept_mode_ == TlsMode::PSK) {
#ifdef MBEDTLS_SSL_HANDSHAKE_WITH_PSK_ENABLED
    if (!parse_hex_psk_(this->psk_hex_, this->psk_bytes_)) {
      ESP_LOGE(TAG, "Invalid hex PSK");
      return false;
    }

    this->psk_ciphersuites_.clear();
#ifdef MBEDTLS_TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256
    this->psk_ciphersuites_.push_back(MBEDTLS_TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256);
#endif
#ifdef MBEDTLS_TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384
    this->psk_ciphersuites_.push_back(MBEDTLS_TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384);
#endif
#ifdef MBEDTLS_TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA
    this->psk_ciphersuites_.push_back(MBEDTLS_TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA);
#endif
#ifdef MBEDTLS_TLS_PSK_WITH_AES_128_GCM_SHA256
    this->psk_ciphersuites_.push_back(MBEDTLS_TLS_PSK_WITH_AES_128_GCM_SHA256);
#endif
#ifdef MBEDTLS_TLS_PSK_WITH_AES_256_GCM_SHA384
    this->psk_ciphersuites_.push_back(MBEDTLS_TLS_PSK_WITH_AES_256_GCM_SHA384);
#endif
#ifdef MBEDTLS_TLS_PSK_WITH_AES_128_CBC_SHA256
    this->psk_ciphersuites_.push_back(MBEDTLS_TLS_PSK_WITH_AES_128_CBC_SHA256);
#endif
#ifdef MBEDTLS_TLS_PSK_WITH_AES_128_CBC_SHA
    this->psk_ciphersuites_.push_back(MBEDTLS_TLS_PSK_WITH_AES_128_CBC_SHA);
#endif
    this->psk_ciphersuites_.push_back(0);

    if (this->psk_ciphersuites_.size() <= 1) {
      ESP_LOGE(TAG, "No PSK ciphersuites compiled into mbedTLS");
      return false;
    }

    auto apply_psk_tls12 = [&](mbedtls_ssl_config &conf) {
#if MBEDTLS_VERSION_MAJOR >= 3
      mbedtls_ssl_conf_min_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_2);
      mbedtls_ssl_conf_max_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_2);
#else
      mbedtls_ssl_conf_min_version(&conf, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_3);
      mbedtls_ssl_conf_max_version(&conf, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_3);
#endif
      mbedtls_ssl_conf_ciphersuites(&conf, this->psk_ciphersuites_.data());
    };

    if (this->connect_mode_ == TlsMode::PSK) {
      apply_psk_tls12(this->client_conf_);
      ret = mbedtls_ssl_conf_psk(&this->client_conf_, this->psk_bytes_.data(),
                                 this->psk_bytes_.size(),
                                 reinterpret_cast<const unsigned char *>(this->psk_identity_.data()),
                                 this->psk_identity_.size());
      if (ret != 0) {
        log_mbedtls_err("mbedtls_ssl_conf_psk(client)", ret);
        return false;
      }
    }

    if (enable_server && this->accept_mode_ == TlsMode::PSK) {
#ifdef MBEDTLS_SSL_SRV_C
      apply_psk_tls12(this->server_conf_);
      mbedtls_ssl_conf_psk_cb(&this->server_conf_, &ZabbixTlsTransport::psk_server_cb_, this);
#else
      ESP_LOGE(TAG, "CONFIG_MBEDTLS_TLS_SERVER is disabled in sdkconfig");
      return false;
#endif
    }
#else
    ESP_LOGE(TAG, "TLS-PSK support is disabled in mbedTLS");
    return false;
#endif
  }
  if (this->connect_mode_ == TlsMode::CERT || this->accept_mode_ == TlsMode::CERT) {
    ret = mbedtls_x509_crt_parse(&this->ca_cert_,
                                 reinterpret_cast<const unsigned char *>(this->ca_pem_.c_str()),
                                 this->ca_pem_.size() + 1);
    if (ret != 0) {
      log_mbedtls_err("mbedtls_x509_crt_parse(ca_cert)", ret);
      return false;
    }

    ret = mbedtls_x509_crt_parse(&this->own_cert_,
                                 reinterpret_cast<const unsigned char *>(this->cert_pem_.c_str()),
                                 this->cert_pem_.size() + 1);
    if (ret != 0) {
      log_mbedtls_err("mbedtls_x509_crt_parse(cert)", ret);
      return false;
    }

#if MBEDTLS_VERSION_MAJOR == 3
    ret = mbedtls_pk_parse_key(&this->own_key_,
                               reinterpret_cast<const unsigned char *>(this->key_pem_.c_str()),
                               this->key_pem_.size() + 1, nullptr, 0, mbedtls_ctr_drbg_random,
                               &this->ctr_drbg_);
#else
    ret = mbedtls_pk_parse_key(&this->own_key_,
                               reinterpret_cast<const unsigned char *>(this->key_pem_.c_str()),
                               this->key_pem_.size() + 1, nullptr, 0);
#endif
    if (ret != 0) {
      log_mbedtls_err("mbedtls_pk_parse_key", ret);
      return false;
    }

    auto apply_cert_conf = [&](mbedtls_ssl_config &conf) -> bool {
#if MBEDTLS_VERSION_MAJOR >= 3
      mbedtls_ssl_conf_min_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_2);
#else
      mbedtls_ssl_conf_min_version(&conf, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_3);
#endif
      mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
      mbedtls_ssl_conf_ca_chain(&conf, &this->ca_cert_, nullptr);
      mbedtls_ssl_conf_verify(&conf, &ZabbixTlsTransport::cert_verify_cb_, this);
      int rc = mbedtls_ssl_conf_own_cert(&conf, &this->own_cert_, &this->own_key_);
      if (rc != 0) {
        log_mbedtls_err("mbedtls_ssl_conf_own_cert", rc);
        return false;
      }
      return true;
    };

    if (this->connect_mode_ == TlsMode::CERT && !apply_cert_conf(this->client_conf_))
      return false;
    if (enable_server && this->accept_mode_ == TlsMode::CERT &&
        !apply_cert_conf(this->server_conf_))
      return false;
  }

  this->initialized_ = true;
  return true;
#endif
}

#if defined(MBEDTLS_SSL_HANDSHAKE_WITH_PSK_ENABLED) && defined(MBEDTLS_SSL_SRV_C)
int ZabbixTlsTransport::psk_server_cb_(void *p_ctx, mbedtls_ssl_context *ssl,
                                       const unsigned char *psk_identity,
                                       size_t psk_identity_len) {
  auto *self = static_cast<ZabbixTlsTransport *>(p_ctx);
  if (self == nullptr || psk_identity == nullptr)
    return -1;
  if (psk_identity_len != self->psk_identity_.size() ||
      std::memcmp(psk_identity, self->psk_identity_.data(), psk_identity_len) != 0) {
    ESP_LOGW(TAG, "Incoming TLS-PSK identity mismatch: received '%s', expected '%s'",
             std::string(reinterpret_cast<const char *>(psk_identity), psk_identity_len).c_str(),
             self->psk_identity_.c_str());
    return -1;
  }
  return mbedtls_ssl_set_hs_psk(ssl, self->psk_bytes_.data(), self->psk_bytes_.size());
}
#endif

std::string ZabbixTlsTransport::format_rfc4514_dn_(const mbedtls_x509_name *dn) {
  std::vector<const mbedtls_x509_name *> nodes;
  for (const mbedtls_x509_name *cur = dn; cur != nullptr; cur = cur->next) {
    if (cur->oid.len > 0)
      nodes.push_back(cur);
  }

  std::string out;
  for (size_t idx = nodes.size(); idx > 0; --idx) {
    const mbedtls_x509_name *n = nodes[idx - 1];
    if (!out.empty()) {
      out.push_back(',');
    }

    const char *short_name = nullptr;
#if MBEDTLS_VERSION_MAJOR >= 4
    static const struct {
      const char *oid;
      const char *name;
    } kDnAttrs[] = {
        {MBEDTLS_OID_AT_CN, "CN"},           {MBEDTLS_OID_AT_SUR_NAME, "SN"},
        {MBEDTLS_OID_AT_GIVEN_NAME, "GN"},  {MBEDTLS_OID_AT_ORGANIZATION, "O"},
        {MBEDTLS_OID_AT_ORG_UNIT, "OU"},    {MBEDTLS_OID_AT_COUNTRY, "C"},
        {MBEDTLS_OID_AT_LOCALITY, "L"},     {MBEDTLS_OID_AT_STATE, "ST"},
        {MBEDTLS_OID_DOMAIN_COMPONENT, "DC"}, {MBEDTLS_OID_PKCS9_EMAIL, "emailAddress"},
    };
    for (const auto &attr : kDnAttrs) {
      const size_t olen = std::strlen(attr.oid);
      if (n->oid.len == olen && std::memcmp(n->oid.p, attr.oid, olen) == 0) {
        short_name = attr.name;
        break;
      }
    }
#else
    if (mbedtls_oid_get_attr_short_name(&n->oid, &short_name) != 0)
      short_name = nullptr;
#endif
    out.append(short_name != nullptr ? short_name : "OID");
    out.push_back('=');

    const auto *val = n->val.p;
    size_t vlen = n->val.len;
    for (size_t i = 0; i < vlen; ++i) {
      char c = static_cast<char>(val[i]);
      bool escape = (c == '"' || c == '+' || c == ',' || c == ';' || c == '<' || c == '>' ||
                     c == '\\');
      if (i == 0 && (c == ' ' || c == '#'))
        escape = true;
      if (i + 1 == vlen && c == ' ')
        escape = true;
      if (escape)
        out.push_back('\\');
      out.push_back(c);
    }
  }
  return out;
}

int ZabbixTlsTransport::cert_verify_cb_(void *data, mbedtls_x509_crt *crt, int depth,
                                        uint32_t *flags) {
  auto *self = static_cast<ZabbixTlsTransport *>(data);
  if (self == nullptr || crt == nullptr || flags == nullptr)
    return MBEDTLS_ERR_X509_BAD_INPUT_DATA;

  if (std::time(nullptr) < 1700000000) {
    *flags &= ~(static_cast<uint32_t>(MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCERT_FUTURE));
  }

  bool dn_mismatch = false;
  if (depth == 0) {
    if (!self->expected_issuer_.empty()) {
      std::string actual_issuer = format_rfc4514_dn_(&crt->issuer);
      if (actual_issuer != self->expected_issuer_) {
        ESP_LOGW(TAG, "Peer cert issuer mismatch: got '%s', expected '%s'", actual_issuer.c_str(),
                 self->expected_issuer_.c_str());
        *flags |= MBEDTLS_X509_BADCERT_OTHER;
        dn_mismatch = true;
      }
    }
    if (!self->expected_subject_.empty()) {
      std::string actual_subject = format_rfc4514_dn_(&crt->subject);
      if (actual_subject != self->expected_subject_) {
        ESP_LOGW(TAG, "Peer cert subject mismatch: got '%s', expected '%s'", actual_subject.c_str(),
                 self->expected_subject_.c_str());
        *flags |= MBEDTLS_X509_BADCERT_OTHER;
        dn_mismatch = true;
      } else {
        *flags &= ~static_cast<uint32_t>(MBEDTLS_X509_BADCERT_CN_MISMATCH);
      }
    }
  }

  return dn_mismatch ? MBEDTLS_ERR_X509_CERT_VERIFY_FAILED : 0;
}

int ZabbixTlsTransport::bio_send_cb_(void *ctx, const unsigned char *buf, size_t len) {
  auto *conn = static_cast<TlsConnection *>(ctx);
  if (conn == nullptr || conn->fd < 0)
    return MBEDTLS_ERR_NET_INVALID_CONTEXT;

  int64_t now = esp_timer_get_time();
  int64_t rem_us = conn->deadline_us - now;
  if (rem_us <= 0)
    return MBEDTLS_ERR_SSL_TIMEOUT;

  fd_set wfds;
  FD_ZERO(&wfds);
  FD_SET(conn->fd, &wfds);
  struct timeval tv{};
  tv.tv_sec = static_cast<time_t>(rem_us / 1000000);
  tv.tv_usec = static_cast<suseconds_t>(rem_us % 1000000);

  int sel = ::select(conn->fd + 1, nullptr, &wfds, nullptr, &tv);
  if (sel == 0)
    return MBEDTLS_ERR_SSL_TIMEOUT;
  if (sel < 0) {
    ESP_LOGW(TAG, "Waiting to send failed: errno %d", errno);
    return MBEDTLS_ERR_NET_SEND_FAILED;
  }

  ssize_t sent = ::send(conn->fd, buf, len, 0);
  if (sent < 0) {
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
      return MBEDTLS_ERR_SSL_WANT_WRITE;
    ESP_LOGW(TAG, "Send failed: errno %d", errno);
    return MBEDTLS_ERR_NET_SEND_FAILED;
  }
  return static_cast<int>(sent);
}

int ZabbixTlsTransport::bio_recv_timeout_cb_(void *ctx, unsigned char *buf, size_t len,
                                             uint32_t timeout) {
  auto *conn = static_cast<TlsConnection *>(ctx);
  if (conn == nullptr || conn->fd < 0)
    return MBEDTLS_ERR_NET_INVALID_CONTEXT;

  int64_t now = esp_timer_get_time();
  int64_t rem_us = conn->deadline_us - now;
  if (timeout > 0) {
    int64_t t_us = static_cast<int64_t>(timeout) * 1000LL;
    if (t_us < rem_us)
      rem_us = t_us;
  }
  if (rem_us <= 0)
    return MBEDTLS_ERR_SSL_TIMEOUT;

  fd_set rfds;
  FD_ZERO(&rfds);
  FD_SET(conn->fd, &rfds);
  struct timeval tv{};
  tv.tv_sec = static_cast<time_t>(rem_us / 1000000);
  tv.tv_usec = static_cast<suseconds_t>(rem_us % 1000000);

  int sel = ::select(conn->fd + 1, &rfds, nullptr, nullptr, &tv);
  if (sel == 0)
    return MBEDTLS_ERR_SSL_TIMEOUT;
  if (sel < 0)
    return MBEDTLS_ERR_NET_RECV_FAILED;

  ssize_t recvd = ::recv(conn->fd, buf, len, 0);
  if (recvd < 0) {
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
      return MBEDTLS_ERR_SSL_WANT_READ;
    return MBEDTLS_ERR_NET_RECV_FAILED;
  }
  if (recvd == 0)
    return MBEDTLS_ERR_SSL_CONN_EOF;
  return static_cast<int>(recvd);
}

bool ZabbixTlsTransport::connect_client(int fd, const std::string &hostname, uint32_t timeout_ms,
                                        TlsConnection &conn) {
  conn.fd = fd;
  conn.use_tls = (this->connect_mode_ != TlsMode::UNENCRYPTED);
  conn.deadline_us = esp_timer_get_time() + static_cast<int64_t>(timeout_ms) * 1000LL;

  if (!conn.use_tls)
    return true;

#ifdef MBEDTLS_SSL_TLS_C
  const int64_t gate_start_us = esp_timer_get_time();
  if (!acquire_handshake_gate(this->handshake_gate_, timeout_ms)) {
    conn.use_tls = false;
    return false;
  }
  HandshakeGateGuard handshake_lock(this->handshake_gate_);
  this->open_session_(conn);
  const int64_t handshake_start_us = esp_timer_get_time();
  const auto gate_ms = static_cast<unsigned>((handshake_start_us - gate_start_us) / 1000);
  auto handshake_ms = [handshake_start_us]() {
    return static_cast<unsigned>((esp_timer_get_time() - handshake_start_us) / 1000);
  };
  mbedtls_ssl_init(&conn.ssl);
  int ret = mbedtls_ssl_setup(&conn.ssl, &this->client_conf_);
  if (ret != 0) {
    log_mbedtls_err("mbedtls_ssl_setup(client)", ret);
    mbedtls_ssl_free(&conn.ssl);
    return false;
  }

  if (this->connect_mode_ == TlsMode::CERT) {
    ret = mbedtls_ssl_set_hostname(&conn.ssl, hostname.c_str());
    if (ret != 0) {
      log_mbedtls_err("mbedtls_ssl_set_hostname(client)", ret);
      mbedtls_ssl_free(&conn.ssl);
      return false;
    }
  }

  mbedtls_ssl_set_bio(&conn.ssl, &conn, &ZabbixTlsTransport::bio_send_cb_, nullptr,
                      &ZabbixTlsTransport::bio_recv_timeout_cb_);

  while ((ret = mbedtls_ssl_handshake(&conn.ssl)) != 0) {
    if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
      log_mbedtls_err("mbedtls_ssl_handshake(client)", ret);
      ESP_LOGW(TAG, "Client TLS handshake failed after %u ms (waited %u ms for its turn)", handshake_ms(), gate_ms);
      mbedtls_ssl_free(&conn.ssl);
      return false;
    }
    if (esp_timer_get_time() >= conn.deadline_us) {
      ESP_LOGW(TAG, "Client TLS handshake timed out after %u ms (waited %u ms for its turn)", handshake_ms(), gate_ms);
      mbedtls_ssl_free(&conn.ssl);
      return false;
    }
  }
  ESP_LOGD(TAG, "Client TLS handshake took %u ms (waited %u ms for its turn)", handshake_ms(), gate_ms);
  return true;
#else
  ESP_LOGE(TAG, "TLS support is disabled in mbedTLS");
  return false;
#endif
}

bool ZabbixTlsTransport::accept_server(int fd, uint32_t timeout_ms, TlsConnection &conn) {
  conn.fd = fd;
  conn.use_tls = (this->accept_mode_ != TlsMode::UNENCRYPTED);
  conn.deadline_us = esp_timer_get_time() + static_cast<int64_t>(timeout_ms) * 1000LL;

  if (!conn.use_tls)
    return true;

#ifdef MBEDTLS_SSL_TLS_C
  const int64_t gate_start_us = esp_timer_get_time();
  if (!acquire_handshake_gate(this->handshake_gate_, timeout_ms)) {
    conn.use_tls = false;
    return false;
  }
  HandshakeGateGuard handshake_lock(this->handshake_gate_);
  this->open_session_(conn);
  const int64_t handshake_start_us = esp_timer_get_time();
  const auto gate_ms = static_cast<unsigned>((handshake_start_us - gate_start_us) / 1000);
  auto handshake_ms = [handshake_start_us]() {
    return static_cast<unsigned>((esp_timer_get_time() - handshake_start_us) / 1000);
  };
  mbedtls_ssl_init(&conn.ssl);
  int ret = mbedtls_ssl_setup(&conn.ssl, &this->server_conf_);
  if (ret != 0) {
    log_mbedtls_err("mbedtls_ssl_setup(server)", ret);
    mbedtls_ssl_free(&conn.ssl);
    return false;
  }

  mbedtls_ssl_set_bio(&conn.ssl, &conn, &ZabbixTlsTransport::bio_send_cb_, nullptr,
                      &ZabbixTlsTransport::bio_recv_timeout_cb_);

  while ((ret = mbedtls_ssl_handshake(&conn.ssl)) != 0) {
    if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
      log_mbedtls_err("mbedtls_ssl_handshake(server)", ret);
      ESP_LOGW(TAG, "Server TLS handshake failed after %u ms (waited %u ms for its turn)", handshake_ms(), gate_ms);
      mbedtls_ssl_free(&conn.ssl);
      return false;
    }
    if (esp_timer_get_time() >= conn.deadline_us) {
      ESP_LOGW(TAG, "Server TLS handshake timed out after %u ms (waited %u ms for its turn)", handshake_ms(), gate_ms);
      mbedtls_ssl_free(&conn.ssl);
      return false;
    }
  }
  ESP_LOGD(TAG, "Server TLS handshake took %u ms (waited %u ms for its turn)", handshake_ms(), gate_ms);
  return true;
#else
  ESP_LOGE(TAG, "TLS support is disabled in mbedTLS");
  return false;
#endif
}

bool ZabbixTlsTransport::write_all(TlsConnection &conn, const uint8_t *data, size_t len,
                                   uint32_t timeout_ms) {
  conn.deadline_us = esp_timer_get_time() + static_cast<int64_t>(timeout_ms) * 1000LL;
  size_t offset = 0;

  while (offset < len) {
    if (conn.use_tls) {
#ifdef MBEDTLS_SSL_TLS_C
      int ret = mbedtls_ssl_write(&conn.ssl, data + offset, len - offset);
      if (ret > 0) {
        offset += static_cast<size_t>(ret);
      } else if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
        if (esp_timer_get_time() >= conn.deadline_us)
          return false;
      } else {
        log_mbedtls_err("mbedtls_ssl_write", ret);
        return false;
      }
#else
      ESP_LOGE(TAG, "TLS support is disabled in mbedTLS");
      return false;
#endif
    } else {
      int64_t rem_us = conn.deadline_us - esp_timer_get_time();
      if (rem_us <= 0)
        return false;
      fd_set wfds;
      FD_ZERO(&wfds);
      FD_SET(conn.fd, &wfds);
      struct timeval tv{};
      tv.tv_sec = static_cast<time_t>(rem_us / 1000000);
      tv.tv_usec = static_cast<suseconds_t>(rem_us % 1000000);
      int sel = ::select(conn.fd + 1, nullptr, &wfds, nullptr, &tv);
      if (sel <= 0)
        return false;
      ssize_t sent = ::send(conn.fd, data + offset, len - offset, 0);
      if (sent <= 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
          continue;
        return false;
      }
      offset += static_cast<size_t>(sent);
    }
  }
  return true;
}

bool ZabbixTlsTransport::read_exact(TlsConnection &conn, uint8_t *buf, size_t len,
                                    uint32_t timeout_ms) {
  conn.deadline_us = esp_timer_get_time() + static_cast<int64_t>(timeout_ms) * 1000LL;
  size_t offset = 0;

  while (offset < len) {
    if (conn.use_tls) {
#ifdef MBEDTLS_SSL_TLS_C
      int ret = mbedtls_ssl_read(&conn.ssl, buf + offset, len - offset);
      if (ret > 0) {
        offset += static_cast<size_t>(ret);
      } else if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
        if (esp_timer_get_time() >= conn.deadline_us)
          return false;
      } else if (ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY || ret == 0) {
        return false;
      } else {
        log_mbedtls_err("mbedtls_ssl_read", ret);
        return false;
      }
#else
      ESP_LOGE(TAG, "TLS support is disabled in mbedTLS");
      return false;
#endif
    } else {
      int64_t rem_us = conn.deadline_us - esp_timer_get_time();
      if (rem_us <= 0)
        return false;
      fd_set rfds;
      FD_ZERO(&rfds);
      FD_SET(conn.fd, &rfds);
      struct timeval tv{};
      tv.tv_sec = static_cast<time_t>(rem_us / 1000000);
      tv.tv_usec = static_cast<suseconds_t>(rem_us % 1000000);
      int sel = ::select(conn.fd + 1, &rfds, nullptr, nullptr, &tv);
      if (sel <= 0)
        return false;
      ssize_t recvd = ::recv(conn.fd, buf + offset, len - offset, 0);
      if (recvd < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
          continue;
        return false;
      }
      if (recvd == 0)
        return false;
      offset += static_cast<size_t>(recvd);
    }
  }
  return true;
}

void ZabbixTlsTransport::close_connection(TlsConnection &conn) {
  if (conn.use_tls) {
#ifdef MBEDTLS_SSL_TLS_C
    conn.deadline_us = esp_timer_get_time() + 500000LL;
    mbedtls_ssl_close_notify(&conn.ssl);
    mbedtls_ssl_free(&conn.ssl);
#endif
    conn.use_tls = false;
  }
  if (conn.has_session) {
    conn.has_session = false;
    this->open_sessions_--;
  }
  if (conn.fd >= 0) {
    ::close(conn.fd);
    conn.fd = -1;
  }
}

}  // namespace esphome::zabbix_agent2