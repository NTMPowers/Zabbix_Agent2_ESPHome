# ESPHome Zabbix Agent 2 (`zabbix_agent2`)

External ESPHome component implementing the Zabbix agent 2 protocol (version 8.0.0, variant 2) for ESP32: passive checks, active checks, sender (trapper) items, and TLS (`unencrypted`, PSK, or certificate) for outgoing and incoming connections.

Built-in keys: `agent.ping`, `agent.version`, `agent.variant`, `agent.hostname`, `agent.hostmetadata`, `agent.discovery`, `system.uptime`. See [Discovery](#discovery) for automatic item creation.

## Requirements

- ESP32 family. ESP8266 is not supported.
- Framework `esp-idf`, or `arduino` on ESPHome 2025.10 or later (requires `sdkconfig_options` support).
- ESPHome's built-in `network`, `json`, and ESP-IDF `mbedtls` components.

## Installation

```yaml
external_components:
  - source:
      type: git
      url: https://github.com/NTMPowers/Zabbix_Agent2_ESPHome
      ref: main
    components: [zabbix_agent2]
```

## Examples

Example templates for Zabbix 8.0 are in [examples/templates/](examples/templates/).

- [`esp32_zabbix_psk.yaml`](examples/esp32_zabbix_psk.yaml) — PSK configuration (ESP-IDF).
- [`esp32_zabbix_cert.yaml`](examples/esp32_zabbix_cert.yaml) — certificate configuration (ESP-IDF).
- [`esp32_wii_balance_board_zabbix_cert.yaml`](examples/esp32_wii_balance_board_zabbix_cert.yaml) — Wii Balance Board with Zabbix agent 2, certificate TLS (Arduino).
- [`esp32_wii_balance_board_zabbix_cert_discovery.yaml`](examples/esp32_wii_balance_board_zabbix_cert_discovery.yaml) — Wii Balance Board with certificate TLS and the generic discovery template. Uses the local `zabbix_agent2` component.
- [`esp32_m5stick_env3_discovery.yaml`](examples/esp32_m5stick_env3_discovery.yaml) — M5StickC Plus with ENV III hat, PSK (ESP-IDF). Demonstrates `agent.discovery` low-level discovery with the generic discovery template.

The examples set `power_save_mode: none` for the WiFi connection. On weak signals, ESPHome's default light power save can delay packets enough to cause TLS handshake timeouts.

## Configuration

```yaml
zabbix_agent2:
  hostname: "my-esp32"
  server:
    - "192.168.1.10"
  server_active:
    - "192.168.1.10"
  items:
    - key: "esp32.temperature"
      name: "Temperature"
      sensor: esp_internal_temp
```

### Options

| Option | Default | Description |
| :--- | :--- | :--- |
| `hostname` | required | Zabbix host name. Must match the host name in Zabbix. |
| `host_metadata` | `""` | Sent in active check requests for auto-registration. |
| `host_interface` | `""` | Optional DNS/interface hint sent in active check requests. |
| `listen_ip` | `""` | IPv4 address to listen on for passive checks; empty listens on all interfaces. Also sent as `ip` in active check requests. |
| `listen_port` | `10050` | Port for passive checks (1024–32767). |
| `server` | `[]` | Agent 2 `Server`: IPs, CIDRs, or DNS names allowed to connect for passive checks. If empty, passive checks are disabled and no port is listened on. |
| `server_active` | `[]` | Agent 2 `ServerActive`: server/proxy addresses (`host:port`) to get active checks from. If empty, active checks are disabled. Also used as sender destination if `server_sender` is not set. |
| `server_sender` | `[]` | Server/proxy addresses (`host:port`) for sender (trapper) data. Defaults to `server_active`, otherwise to usable `server` entries (plain IPs/DNS names or `/32` hosts) on port 10051. |
| `source_ip` | `""` | Source IPv4 address for outgoing connections. Empty uses the default interface address. |
| `refresh_active_checks` | `60s` | Interval for requesting updated active item lists from `server_active`. |
| `heartbeat_frequency` | `60s` | Interval for `active check heartbeat` packets. `0` disables. |
| `buffer_send` | `5s` | Maximum time active values are held before flushing. |
| `buffer_size` | `1000` | Maximum buffered active values per cluster (2–65535). |
| `key_prefix` | `""` | Optional item-key prefix for use with the generic discovery template: polled keys are unwrapped from `<prefix>[<key>,<category>]` and trapper values are sent with wrapped keys. Empty disables wrapping. |
| `timeout` | `10s` | Connect, TLS handshake, and read/write timeout. |
| `tls_connect` | `unencrypted` | Agent 2 `TLSConnect` for outgoing connections (active checks/sender): `unencrypted`, `psk`, or `cert`. |
| `tls_accept` | `unencrypted` | Agent 2 `TLSAccept` for incoming passive connections: `unencrypted`, `psk`, or `cert`. |
| `tls_psk_identity` | — | Required when `tls_connect` or `tls_accept` is `psk`. |
| `tls_psk_file` | — | Required when `tls_connect` or `tls_accept` is `psk`. Hex PSK (32–512 chars), as a file path or the value itself (e.g. from `!secret`). |
| `tls_ca_file` | — | Required when `tls_connect` or `tls_accept` is `cert`. CA certificate, as a file path or inline PEM. |
| `tls_cert_file` | — | Required when `tls_connect` or `tls_accept` is `cert`. Device certificate, as a file path or inline PEM. |
| `tls_key_file` | — | Required when `tls_connect` or `tls_accept` is `cert`. Unencrypted device private key, as a file path or inline PEM. |
| `tls_server_cert_issuer` | `""` | Optional RFC 4514 issuer DN the peer certificate must match. |
| `tls_server_cert_subject` | `""` | Optional RFC 4514 subject DN the peer certificate must match. |

For `server`, `server_active`, and `server_sender`, `host:port` accepts a single address, `;`-separated addresses for HA failover within a cluster, and `,`-separated addresses or a YAML list for independent clusters. Sender traffic supports up to 32 independent clusters.

### Items

Each entry takes a `key` and one entity ID (`sensor`, `binary_sensor`, `text_sensor`, `switch`, `number`, or `select`), plus optional `name`, `send_on_change` and `send_on_update` (both default `false`), `accuracy_decimals` (0–6, sensor/number formatting), and `poller` (manual polling-component override). The item `name` controls the name returned by discovery and used by the discovery template; if omitted or empty, it defaults to the ESPHome entity name.

The two send options are independent:

- `send_on_change: true` sends a trapper item only when the published value differs from the previous value.
- `send_on_update: true` sends a trapper item on every publish, even when the value is unchanged. Use this for event-like measurements that can repeat the same value, such as successive weighings.

Both can be enabled; `send_on_update` includes changes, so no duplicate sends occur. If neither is enabled, no trapper items are sent and bound polling sensors are refreshed on demand when Zabbix polls them. Background polling by ESPHome stays enabled when either send option is set on a polling sensor.

Sender values are sent promptly and are not retried after a failed or rejected request. The in-memory handoff holds at most 32 events and discards values that have waited five seconds; drops and failed deliveries are logged. If a matching active-check destination reports this host as missing, its sender values are discarded until active checks succeed. Other hosts and destinations remain independent.

Autoregistration uses `server_active` and requires an autoregistration action on the Zabbix server. `server` only permits passive checks, and `server_sender` alone does not register a host.

### Discovery

The [generic discovery template](examples/templates/template_esp32_agent_discovery.yaml) uses the active `agent.discovery` check to create Zabbix items from the entries in `zabbix_agent2.items`. It selects a numeric or text item and active or trapper access based on each entity and its send settings. Names, units and other entity metadata are included in the discovery data.

1. Import the template into Zabbix 8.0 and link **ESP32 by Zabbix agent discovery** to the host.
2. Set `key_prefix: "esp32"`, configure `server_active`, and list the entities to discover in the ESPHome YAML. Configure TLS to match the host.
3. Flash the device. Zabbix creates or updates items when the discovery rule runs.

```yaml
zabbix_agent2:
  hostname: "my-esp32"
  key_prefix: "esp32"
  server_active:
    - "192.168.1.10"
  items:
    - key: "env.temperature"
      name: "Room temperature"
      sensor: room_temperature
      accuracy_decimals: 1
    - key: "button.a"
      name: "Button A"
      binary_sensor: button_a
      send_on_change: true
```

The entity IDs in the example must be defined elsewhere in the ESPHome YAML. Discovery settings are:

| Setting | Behavior |
| :--- | :--- |
| `key` | Required unique item key. The template wraps it as `esp32[<key>,<category>]`. |
| `name` | Zabbix item name; defaults to the ESPHome entity name when omitted or empty. |
| Entity ID | Exactly one of `sensor`, `binary_sensor`, `text_sensor`, `switch`, `number`, or `select`. |
| `send_on_change`, `send_on_update` | Both default to `false`: Zabbix creates an active item. Enable either to create a trapper item; values are sent on changes or every publish, respectively. |
| `accuracy_decimals` | Optional value formatting for sensors and numbers, from 0 to 6. Sensors otherwise use their entity accuracy. |
| `poller` | Optional ID of the entity's polling component, if it cannot be identified automatically. |

For active items, the polling interval is taken from the associated ESPHome polling component's `update_interval`, rounded down to whole seconds with a minimum of 1 second. If there is no usable polling interval, it defaults to `1m`. Trapper items are sent on publication rather than on a Zabbix polling schedule.

The template's discovery rule runs every `1h` and deletes no-longer-discovered items after `30d`; both settings can be changed in Zabbix. Firmware changes appear after the next discovery run. `refresh_active_checks` (default `60s`) controls how often the device refreshes its active-check list, not the discovery rule's schedule.

### Sender action

```yaml
- zabbix_agent2.send:
    key: "my.trapper.key"
    value: "1"
    # host: "other-host"
```

### TLS

#### PSK

Generate a 256-bit PSK (`openssl rand -hex 32`), store it in `secrets.yaml` as `zabbix_psk`, and configure:

```yaml
zabbix_agent2:
  hostname: "my-esp32"
  tls_connect: psk
  tls_accept: psk
  tls_psk_identity: "my-esp32-psk"
  tls_psk_file: !secret zabbix_psk
```

In Zabbix, set the host encryption to PSK for connections to and from the host, with the same identity and PSK. For auto-registration, enable PSK with the same identity and PSK under Administration → General → Autoregistration.

#### Certificates

Place the CA certificate, device certificate, and unencrypted private key in a `certs/` directory next to the device YAML (ESPHome embeds them at build time):

```yaml
zabbix_agent2:
  hostname: "my-esp32"
  tls_connect: cert
  tls_accept: cert
  tls_ca_file: "certs/zabbix_ca.crt"
  tls_cert_file: "certs/esp32.crt"
  tls_key_file: "certs/esp32.key"
  tls_server_cert_issuer: "CN=Zabbix CA"
  tls_server_cert_subject: "CN=Zabbix Server"
```

`tls_server_cert_issuer` and `tls_server_cert_subject` take RFC 4514 DNs without spaces after commas. Get the exact format from a certificate with:

```bash
openssl x509 -in zabbix_server.crt -noout -issuer -subject \
  -nameopt esc_2253,esc_ctrl,utf8,dump_nostr,dump_unknown,dump_der,sep_comma_plus,dn_rev,sname
```

## Tested versions

Tested with ESPHome 2026.11.3 (ESP-IDF 5.5.6, Arduino 3.3.12) and ESPHome 2026.12.1 (ESP-IDF 6.1.1, Arduino 4.0.0).

## License

AGPL-3.0-only. See [LICENSE](LICENSE).
