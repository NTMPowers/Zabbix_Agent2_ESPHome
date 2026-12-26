// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <mbedtls/version.h>
#if MBEDTLS_VERSION_MAJOR < 4
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#endif
#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>

namespace esphome::zabbix_agent2 {

enum class TlsMode : uint8_t {
  UNENCRYPTED = 0,
  PSK = 1,
  CERT = 2,
};

struct TlsConnection {
  int fd{-1};
  bool use_tls{false};
  bool has_session{false};
  mbedtls_ssl_context ssl{};
  int64_t deadline_us{0};
};

class ZabbixTlsTransport {
 public:
  ZabbixTlsTransport() = default;
  ~ZabbixTlsTransport();

  ZabbixTlsTransport(const ZabbixTlsTransport &) = delete;
  ZabbixTlsTransport &operator=(const ZabbixTlsTransport &) = delete;

  void set_connect_mode(TlsMode mode) { this->connect_mode_ = mode; }
  void set_accept_mode(TlsMode mode) { this->accept_mode_ = mode; }
  TlsMode connect_mode() const { return this->connect_mode_; }
  TlsMode accept_mode() const { return this->accept_mode_; }

  void set_psk(const std::string &identity, const std::string &hex_psk);
  void set_certificates(const std::string &ca_pem, const std::string &cert_pem,
                        const std::string &key_pem);
  void set_server_cert_constraints(const std::string &issuer, const std::string &subject);

  bool init(bool enable_server);

  bool connect_client(int fd, const std::string &hostname, uint32_t timeout_ms,
                      TlsConnection &conn);
  bool accept_server(int fd, uint32_t timeout_ms, TlsConnection &conn);

  bool write_all(TlsConnection &conn, const uint8_t *data, size_t len, uint32_t timeout_ms);
  bool read_exact(TlsConnection &conn, uint8_t *buf, size_t len, uint32_t timeout_ms);
  void close_connection(TlsConnection &conn);

  const std::string &psk_identity() const { return this->psk_identity_; }
  size_t psk_byte_length() const { return this->psk_bytes_.size(); }

 protected:
  static int bio_send_cb_(void *ctx, const unsigned char *buf, size_t len);
  static int bio_recv_timeout_cb_(void *ctx, unsigned char *buf, size_t len, uint32_t timeout);
  static int psk_server_cb_(void *p_ctx, mbedtls_ssl_context *ssl,
                            const unsigned char *psk_identity, size_t psk_identity_len);
  static int cert_verify_cb_(void *data, mbedtls_x509_crt *crt, int depth, uint32_t *flags);

  static std::string format_rfc4514_dn_(const mbedtls_x509_name *dn);
  static bool parse_hex_psk_(const std::string &hex, std::vector<uint8_t> &out);

  TlsMode connect_mode_{TlsMode::UNENCRYPTED};
  TlsMode accept_mode_{TlsMode::UNENCRYPTED};
  void open_session_(TlsConnection &conn);

  SemaphoreHandle_t handshake_gate_{nullptr};
  std::atomic<int> open_sessions_{0};
  bool initialized_{false};
  bool server_enabled_{false};

  std::string psk_identity_;
  std::string psk_hex_;
  std::vector<uint8_t> psk_bytes_;

  std::string ca_pem_;
  std::string cert_pem_;
  std::string key_pem_;
  std::string expected_issuer_;
  std::string expected_subject_;

#if MBEDTLS_VERSION_MAJOR < 4
  mbedtls_entropy_context entropy_{};
  mbedtls_ctr_drbg_context ctr_drbg_{};
#endif
  mbedtls_ssl_config client_conf_{};
  mbedtls_ssl_config server_conf_{};
  mbedtls_x509_crt ca_cert_{};
  mbedtls_x509_crt own_cert_{};
  mbedtls_pk_context own_key_{};
  std::vector<int> psk_ciphersuites_;
};

}  // namespace esphome::zabbix_agent2