# SPDX-License-Identifier: AGPL-3.0-only

from pathlib import Path
import ipaddress
import re

import esphome.automation as automation
import esphome.codegen as cg
from esphome.components import (
    binary_sensor,
    number,
    select,
    sensor,
    switch,
    text_sensor,
)
import esphome.components.esp32 as esp32_comp
from esphome.components.esp32 import add_idf_sdkconfig_option
import esphome.config_validation as cv
from esphome.const import CONF_ID, CONF_KEY, CONF_NAME, CONF_TIMEOUT, CONF_VALUE
from esphome.core import CORE, ID

CODEOWNERS = ["@custom"]
DEPENDENCIES = ["network"]
AUTO_LOAD = ["json"]

CONF_HOST = "host"
CONF_HOSTNAME = "hostname"
CONF_HOST_METADATA = "host_metadata"
CONF_HOST_INTERFACE = "host_interface"
CONF_LISTEN_IP = "listen_ip"
CONF_LISTEN_PORT = "listen_port"
CONF_SERVER = "server"
CONF_SERVER_ACTIVE = "server_active"
CONF_SERVER_SENDER = "server_sender"
CONF_SOURCE_IP = "source_ip"
CONF_REFRESH_ACTIVE_CHECKS = "refresh_active_checks"
CONF_HEARTBEAT_FREQUENCY = "heartbeat_frequency"
CONF_BUFFER_SEND = "buffer_send"
CONF_BUFFER_SIZE = "buffer_size"
CONF_DISCOVERY = "discovery"

CONF_TLS_CONNECT = "tls_connect"
CONF_TLS_ACCEPT = "tls_accept"
CONF_TLS_PSK_IDENTITY = "tls_psk_identity"
CONF_TLS_PSK_FILE = "tls_psk_file"
CONF_TLS_CA_FILE = "tls_ca_file"
CONF_TLS_CERT_FILE = "tls_cert_file"
CONF_TLS_KEY_FILE = "tls_key_file"
CONF_TLS_SERVER_CERT_ISSUER = "tls_server_cert_issuer"
CONF_TLS_SERVER_CERT_SUBJECT = "tls_server_cert_subject"

CONF_ITEMS = "items"
CONF_DESCRIPTION = "description"
CONF_SENSOR = "sensor"
CONF_BINARY_SENSOR = "binary_sensor"
CONF_TEXT_SENSOR = "text_sensor"
CONF_SWITCH = "switch"
CONF_NUMBER = "number"
CONF_SELECT = "select"
CONF_POLLER = "poller"
CONF_SEND_ON_CHANGE = "send_on_change"
CONF_SEND_ON_UPDATE = "send_on_update"
CONF_ACCURACY_DECIMALS = "accuracy_decimals"

zabbix_agent2_ns = cg.esphome_ns.namespace("zabbix_agent2")
ZabbixAgent2Component = zabbix_agent2_ns.class_("ZabbixAgent2Component", cg.Component)
ZabbixSendAction = zabbix_agent2_ns.class_("ZabbixSendAction", automation.Action)
TlsMode = zabbix_agent2_ns.enum("TlsMode", is_class=True)

TLS_MODES = {
    "unencrypted": TlsMode.UNENCRYPTED,
    "psk": TlsMode.PSK,
    "cert": TlsMode.CERT,
}

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

_EXCLUDED_PARENT_ID_KEYS = {
    CONF_ID,
    "i2c_id",
    "uart_id",
    "spi_id",
    "one_wire_id",
    "time_id",
    "wifi_id",
    "ble_client_id",
    "offset_id",
    "ota_id",
    "web_server_id",
}


def _find_parent_poller_id(node, target_id, current_parent_id=None):
    if isinstance(node, dict):
        node_id = node.get(CONF_ID)
        if node_id == target_id:
            return current_parent_id

        next_parent = current_parent_id
        if isinstance(node_id, ID):
            next_parent = node_id
        else:
            for k, v in node.items():
                if k not in _EXCLUDED_PARENT_ID_KEYS and isinstance(v, ID):
                    next_parent = v
                    break

        for k, v in node.items():
            if k == "zabbix_agent2":
                continue
            found = _find_parent_poller_id(v, target_id, next_parent)
            if found is not None:
                return found
    elif isinstance(node, list):
        for item in node:
            found = _find_parent_poller_id(item, target_id, current_parent_id)
            if found is not None:
                return found
    return None


def _check_psk_hex(value):
    if len(value) < 32 or len(value) > 512 or (len(value) % 2) != 0:
        raise cv.Invalid(
            "tls_psk_file must contain an even-length hex string between 32 and 512 "
            "characters (16 to 256 bytes)."
        )
    if not _HEX_RE.match(value):
        raise cv.Invalid(
            "tls_psk_file must contain only hexadecimal characters (0-9, a-f, A-F)."
        )
    return value.lower()


def _validate_psk_file(value):
    value = cv.string_strict(value).strip()
    if _HEX_RE.match(value):
        return _check_psk_hex(value)
    path = Path(value)
    if not path.is_absolute():
        path = Path(CORE.config_dir) / path
    if not path.is_file():
        raise cv.Invalid(f"tls_psk_file not found: {path}")
    return _check_psk_hex(path.read_text(encoding="utf-8").strip())


def _validate_ipv4(value):
    value = cv.string_strict(value).strip()
    if not value:
        return ""
    try:
        return str(ipaddress.IPv4Address(value))
    except ipaddress.AddressValueError as err:
        raise cv.Invalid(f"expected an IPv4 address, got '{value}'") from err


def _load_pem_or_inline(value, label):
    value = cv.string_strict(value)
    if "-----BEGIN " in value:
        return value
    path = Path(value)
    if not path.is_absolute():
        path = Path(CORE.config_dir) / path
    if not path.is_file():
        raise cv.Invalid(
            f"{label} does not contain inline PEM data and file was not found: {path}"
        )
    content = path.read_text(encoding="utf-8")
    if "-----BEGIN " not in content:
        raise cv.Invalid(f"{label} file '{path}' does not appear to be valid PEM data.")
    return content


def _validate_clusters(value, label):
    if isinstance(value, str):
        clusters = [c.strip() for c in value.split(",") if c.strip()]
    elif isinstance(value, list):
        clusters = []
        for entry in value:
            s = cv.string_strict(entry).strip()
            if s:
                for c in s.split(","):
                    if c.strip():
                        clusters.append(c.strip())
    else:
        raise cv.Invalid(f"{label} must be a string or a list of strings.")
    if len(clusters) > 32:
        raise cv.Invalid(f"A maximum of 32 {label} clusters is supported.")
    return clusters


def _validate_server_active(value):
    return _validate_clusters(value, CONF_SERVER_ACTIVE)


def _validate_server_sender(value):
    return _validate_clusters(value, CONF_SERVER_SENDER)


def _sender_fallback_from_server(server_entries):
    # Sender destination fallback: usable `server` entries (plain IPs or DNS
    # names, or /32 hosts) become sender clusters on the default trapper
    # port (10051, applied when parsing endpoints in C++). CIDR ranges
    # covering multiple hosts cannot be sender destinations and are skipped.
    hosts = []
    for entry in server_entries:
        e = entry.strip()
        if not e:
            continue
        if "/" in e:
            ip_part, _, prefix = e.partition("/")
            if prefix.strip() != "32":
                continue
            e = ip_part.strip()
        if e:
            hosts.append(e)
    return hosts


def _validate_server(value):
    if isinstance(value, str):
        entries = [e.strip() for e in value.split(",") if e.strip()]
    elif isinstance(value, list):
        entries = []
        for entry in value:
            s = cv.string_strict(entry).strip()
            if s:
                for e in s.split(","):
                    if e.strip():
                        entries.append(e.strip())
    else:
        raise cv.Invalid("server must be a string or a list of strings.")
    return entries


def _validate_zabbix_config(config):
    tls_modes = (config[CONF_TLS_CONNECT], config[CONF_TLS_ACCEPT])

    if "psk" in tls_modes:
        if CONF_TLS_PSK_IDENTITY not in config or CONF_TLS_PSK_FILE not in config:
            raise cv.Invalid(
                "tls_psk_identity and tls_psk_file are required when tls_connect "
                "or tls_accept is 'psk'."
            )
    if "cert" in tls_modes:
        for field in (CONF_TLS_CA_FILE, CONF_TLS_CERT_FILE, CONF_TLS_KEY_FILE):
            if field not in config:
                raise cv.Invalid(
                    f"{field} is required when tls_connect or tls_accept is 'cert'."
                )
        config[CONF_TLS_CA_FILE] = _load_pem_or_inline(
            config[CONF_TLS_CA_FILE], CONF_TLS_CA_FILE
        )
        config[CONF_TLS_CERT_FILE] = _load_pem_or_inline(
            config[CONF_TLS_CERT_FILE], CONF_TLS_CERT_FILE
        )
        config[CONF_TLS_KEY_FILE] = _load_pem_or_inline(
            config[CONF_TLS_KEY_FILE], CONF_TLS_KEY_FILE
        )

    seen_keys = set()
    for item in config[CONF_ITEMS]:
        k = item[CONF_KEY]
        if k in seen_keys:
            raise cv.Invalid(f"Duplicate Zabbix item key '{k}' in items list.")
        seen_keys.add(k)

    return config


ENTITY_SCHEMA = cv.All(
    cv.Schema(
        {
            cv.Required(CONF_KEY): cv.string_strict,
            cv.Optional(CONF_SENSOR): cv.use_id(sensor.Sensor),
            cv.Optional(CONF_BINARY_SENSOR): cv.use_id(binary_sensor.BinarySensor),
            cv.Optional(CONF_TEXT_SENSOR): cv.use_id(text_sensor.TextSensor),
            cv.Optional(CONF_SWITCH): cv.use_id(switch.Switch),
            cv.Optional(CONF_NUMBER): cv.use_id(number.Number),
            cv.Optional(CONF_SELECT): cv.use_id(select.Select),
            cv.Optional(CONF_POLLER): cv.use_id(cg.PollingComponent),
            cv.Optional(CONF_SEND_ON_CHANGE, default=False): cv.boolean,
            cv.Optional(CONF_SEND_ON_UPDATE, default=False): cv.boolean,
            cv.Optional(CONF_ACCURACY_DECIMALS): cv.int_range(min=0, max=6),
            cv.Optional(CONF_NAME, default=""): cv.All(cv.string_strict, cv.Length(max=255)),
            cv.Optional(CONF_DESCRIPTION): cv.string_strict,
        }
    ),
    cv.has_exactly_one_key(
        CONF_SENSOR,
        CONF_BINARY_SENSOR,
        CONF_TEXT_SENSOR,
        CONF_SWITCH,
        CONF_NUMBER,
        CONF_SELECT,
    ),
)

CONFIG_SCHEMA = cv.All(
    cv.Schema(
        {
            cv.GenerateID(): cv.declare_id(ZabbixAgent2Component),
            cv.Required(CONF_HOSTNAME): cv.All(cv.string_strict, cv.Length(min=1, max=128)),
            cv.Optional(CONF_HOST_METADATA, default=""): cv.All(
                cv.string, cv.Length(max=2034)
            ),
            cv.Optional(CONF_HOST_INTERFACE, default=""): cv.All(
                cv.string, cv.Length(max=255)
            ),
            cv.Optional(CONF_LISTEN_IP, default=""): _validate_ipv4,
            cv.Optional(CONF_LISTEN_PORT, default=10050): cv.int_range(min=1024, max=32767),
            cv.Optional(CONF_SERVER, default=[]): _validate_server,
            cv.Optional(CONF_SERVER_ACTIVE, default=[]): _validate_server_active,
            cv.Optional(CONF_SERVER_SENDER, default=[]): _validate_server_sender,
            cv.Optional(CONF_SOURCE_IP, default=""): _validate_ipv4,
            cv.Optional(
                CONF_REFRESH_ACTIVE_CHECKS, default="60s"
            ): cv.positive_time_period_seconds,
            cv.Optional(
                CONF_HEARTBEAT_FREQUENCY, default="60s"
            ): cv.positive_time_period_seconds,
            cv.Optional(CONF_BUFFER_SEND, default="5s"): cv.positive_time_period_seconds,
            cv.Optional(CONF_BUFFER_SIZE, default=1000): cv.int_range(min=2, max=65535),
            cv.Optional(CONF_DISCOVERY, default=False): cv.boolean,
            cv.Optional(CONF_TIMEOUT, default="10s"): cv.positive_time_period_seconds,
            cv.Optional(CONF_TLS_CONNECT, default="unencrypted"): cv.one_of(
                "unencrypted", "psk", "cert", lower=True
            ),
            cv.Optional(CONF_TLS_ACCEPT, default="unencrypted"): cv.one_of(
                "unencrypted", "psk", "cert", lower=True
            ),
            cv.Optional(CONF_TLS_PSK_IDENTITY): cv.string_strict,
            cv.Optional(CONF_TLS_PSK_FILE): _validate_psk_file,
            cv.Optional(CONF_TLS_CA_FILE): cv.string_strict,
            cv.Optional(CONF_TLS_CERT_FILE): cv.string_strict,
            cv.Optional(CONF_TLS_KEY_FILE): cv.string_strict,
            cv.Optional(CONF_TLS_SERVER_CERT_ISSUER, default=""): cv.string,
            cv.Optional(CONF_TLS_SERVER_CERT_SUBJECT, default=""): cv.string,
            cv.Optional(CONF_ITEMS, default=[]): cv.ensure_list(ENTITY_SCHEMA),
        }
    ).extend(cv.COMPONENT_SCHEMA),
    cv.only_on_esp32,
    _validate_zabbix_config,
)


def _configure_mbedtls_sdkconfig(listening: bool, tls_connect_str: str, tls_accept_str: str):
    tls_modes = (tls_connect_str, tls_accept_str)
    if tls_modes == ("unencrypted", "unencrypted"):
        return

    server_tls = listening and tls_accept_str != "unencrypted"

    if hasattr(esp32_comp, "require_mbedtls_tls"):
        esp32_comp.require_mbedtls_tls()
    if server_tls and hasattr(esp32_comp, "require_mbedtls_tls_server"):
        esp32_comp.require_mbedtls_tls_server()
    if "cert" in tls_modes and hasattr(esp32_comp, "require_mbedtls_peer_cert"):
        esp32_comp.require_mbedtls_peer_cert()
    if hasattr(esp32_comp, "require_mbedtls_tls_extras"):
        esp32_comp.require_mbedtls_tls_extras()

    try:
        add_idf_sdkconfig_option("CONFIG_MBEDTLS_TLS_ENABLED", True)
        # A handshake is mostly calculation; -O2 instead of -Os costs about 25 KB of flash.
        add_idf_sdkconfig_option("CONFIG_MBEDTLS_COMPILER_OPTIMIZATION_SIZE", False)
        add_idf_sdkconfig_option("CONFIG_MBEDTLS_COMPILER_OPTIMIZATION_PERF", True)
        if tls_connect_str != "unencrypted":
            add_idf_sdkconfig_option("CONFIG_MBEDTLS_TLS_CLIENT", True)
        if server_tls:
            add_idf_sdkconfig_option("CONFIG_MBEDTLS_TLS_SERVER", True)
        add_idf_sdkconfig_option("CONFIG_MBEDTLS_PSK_MODES", True)
        add_idf_sdkconfig_option("CONFIG_MBEDTLS_KEY_EXCHANGE_PSK", True)
        add_idf_sdkconfig_option("CONFIG_MBEDTLS_KEY_EXCHANGE_ECDHE_PSK", True)
        add_idf_sdkconfig_option("CONFIG_MBEDTLS_KEY_EXCHANGE_DHE_PSK", True)
        add_idf_sdkconfig_option("CONFIG_MBEDTLS_AES_C", True)
        add_idf_sdkconfig_option("CONFIG_MBEDTLS_GCM_C", True)
        add_idf_sdkconfig_option("CONFIG_MBEDTLS_SHA256_C", True)
        if "cert" in tls_modes:
            add_idf_sdkconfig_option("CONFIG_MBEDTLS_SSL_KEEP_PEER_CERTIFICATE", True)
    except ValueError as err:
        raise cv.Invalid(
            "Your ESPHome version does not support sdkconfig_options with the arduino framework. "
            "Please use 'framework: type: esp-idf' or upgrade ESPHome."
        ) from err


async def _resolve_poller(item, entity_id):
    if CONF_POLLER in item:
        return await cg.get_variable(item[CONF_POLLER])
    parent_id = _find_parent_poller_id(CORE.config, entity_id)
    if parent_id is not None:
        return await cg.get_variable(parent_id)
    return None


async def to_code(config):
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)

    tls_connect_str = config[CONF_TLS_CONNECT]
    tls_accept_str = config[CONF_TLS_ACCEPT]
    _configure_mbedtls_sdkconfig(
        bool(config[CONF_SERVER]), tls_connect_str, tls_accept_str
    )

    cg.add(var.set_hostname(config[CONF_HOSTNAME]))
    if config[CONF_HOST_METADATA]:
        cg.add(var.set_host_metadata(config[CONF_HOST_METADATA]))
    if config[CONF_HOST_INTERFACE]:
        cg.add(var.set_host_interface(config[CONF_HOST_INTERFACE]))

    if config[CONF_LISTEN_IP]:
        cg.add(var.set_listen_ip(config[CONF_LISTEN_IP]))
    cg.add(var.set_listen_port(config[CONF_LISTEN_PORT]))
    for srv in config[CONF_SERVER]:
        cg.add(var.add_allowed_server(srv))

    for cluster_str in config[CONF_SERVER_ACTIVE]:
        cg.add(var.add_server_active_cluster(cluster_str))

    # Sender (trapper) destinations are independent of active checks:
    # server_sender if set, else server_active, else usable server entries.
    sender_clusters = config[CONF_SERVER_SENDER] or config[CONF_SERVER_ACTIVE]
    if not sender_clusters:
        sender_clusters = _sender_fallback_from_server(config[CONF_SERVER])
    for cluster_str in sender_clusters:
        cg.add(var.add_sender_cluster(cluster_str))
    if config[CONF_SOURCE_IP]:
        cg.add(var.set_source_ip(config[CONF_SOURCE_IP]))

    cg.add(
        var.set_refresh_active_checks_ms(
            config[CONF_REFRESH_ACTIVE_CHECKS].total_milliseconds
        )
    )
    cg.add(
        var.set_heartbeat_frequency_ms(
            config[CONF_HEARTBEAT_FREQUENCY].total_milliseconds
        )
    )
    cg.add(var.set_buffer_send_ms(config[CONF_BUFFER_SEND].total_milliseconds))
    cg.add(var.set_buffer_size(config[CONF_BUFFER_SIZE]))
    cg.add(var.set_discovery_enabled(config[CONF_DISCOVERY]))
    cg.add(var.set_timeout_ms(config[CONF_TIMEOUT].total_milliseconds))

    cg.add(var.set_tls_connect_mode(TLS_MODES[tls_connect_str]))
    cg.add(var.set_tls_accept_mode(TLS_MODES[tls_accept_str]))
    if "psk" in (tls_connect_str, tls_accept_str):
        cg.add(var.set_psk(config[CONF_TLS_PSK_IDENTITY], config[CONF_TLS_PSK_FILE]))
    if "cert" in (tls_connect_str, tls_accept_str):
        cg.add(
            var.set_certificates(
                config[CONF_TLS_CA_FILE],
                config[CONF_TLS_CERT_FILE],
                config[CONF_TLS_KEY_FILE],
            )
        )
        if config[CONF_TLS_SERVER_CERT_ISSUER]:
            cg.add(var.set_server_cert_issuer(config[CONF_TLS_SERVER_CERT_ISSUER]))
        if config[CONF_TLS_SERVER_CERT_SUBJECT]:
            cg.add(var.set_server_cert_subject(config[CONF_TLS_SERVER_CERT_SUBJECT]))

    for item in config[CONF_ITEMS]:
        key = item[CONF_KEY]
        send_on_change = item[CONF_SEND_ON_CHANGE]
        send_on_update = item[CONF_SEND_ON_UPDATE]
        decimals = item.get(CONF_ACCURACY_DECIMALS, -1)
        item_name = item.get(CONF_NAME, "")
        description = item.get(CONF_DESCRIPTION, "")
        has_description = CONF_DESCRIPTION in item

        if CONF_SENSOR in item:
            ent = await cg.get_variable(item[CONF_SENSOR])
            poller = await _resolve_poller(item, item[CONF_SENSOR])
            if poller is not None:
                cg.add(var.bind_sensor(key, ent, send_on_change, send_on_update, decimals, item_name, description, has_description, poller))
            else:
                cg.add(var.bind_sensor(key, ent, send_on_change, send_on_update, decimals, item_name, description, has_description))
        elif CONF_BINARY_SENSOR in item:
            ent = await cg.get_variable(item[CONF_BINARY_SENSOR])
            poller = await _resolve_poller(item, item[CONF_BINARY_SENSOR])
            if poller is not None:
                cg.add(var.bind_binary_sensor(key, ent, send_on_change, send_on_update, item_name, description, has_description, poller))
            else:
                cg.add(var.bind_binary_sensor(key, ent, send_on_change, send_on_update, item_name, description, has_description))
        elif CONF_TEXT_SENSOR in item:
            ent = await cg.get_variable(item[CONF_TEXT_SENSOR])
            poller = await _resolve_poller(item, item[CONF_TEXT_SENSOR])
            if poller is not None:
                cg.add(var.bind_text_sensor(key, ent, send_on_change, send_on_update, item_name, description, has_description, poller))
            else:
                cg.add(var.bind_text_sensor(key, ent, send_on_change, send_on_update, item_name, description, has_description))
        elif CONF_SWITCH in item:
            ent = await cg.get_variable(item[CONF_SWITCH])
            poller = await _resolve_poller(item, item[CONF_SWITCH])
            if poller is not None:
                cg.add(var.bind_switch(key, ent, send_on_change, send_on_update, item_name, description, has_description, poller))
            else:
                cg.add(var.bind_switch(key, ent, send_on_change, send_on_update, item_name, description, has_description))
        elif CONF_NUMBER in item:
            ent = await cg.get_variable(item[CONF_NUMBER])
            poller = await _resolve_poller(item, item[CONF_NUMBER])
            if poller is not None:
                cg.add(var.bind_number(key, ent, send_on_change, send_on_update, decimals, item_name, description, has_description, poller))
            else:
                cg.add(var.bind_number(key, ent, send_on_change, send_on_update, decimals, item_name, description, has_description))
        elif CONF_SELECT in item:
            ent = await cg.get_variable(item[CONF_SELECT])
            poller = await _resolve_poller(item, item[CONF_SELECT])
            if poller is not None:
                cg.add(var.bind_select(key, ent, send_on_change, send_on_update, item_name, description, has_description, poller))
            else:
                cg.add(var.bind_select(key, ent, send_on_change, send_on_update, item_name, description, has_description))


ZABBIX_SEND_SCHEMA = cv.Schema(
    {
        cv.GenerateID(): cv.use_id(ZabbixAgent2Component),
        cv.Required(CONF_KEY): cv.templatable(cv.string_strict),
        cv.Required(CONF_VALUE): cv.templatable(cv.string),
        cv.Optional(CONF_HOST): cv.templatable(cv.string_strict),
    }
)


@automation.register_action(
    "zabbix_agent2.send", ZabbixSendAction, ZABBIX_SEND_SCHEMA, synchronous=False
)
async def zabbix_send_to_code(config, action_id, template_arg, args):
    parent = await cg.get_variable(config[CONF_ID])
    var = cg.new_Pvariable(action_id, template_arg, parent)

    tmpl_key = await cg.templatable(config[CONF_KEY], args, cg.std_string)
    cg.add(var.set_key(tmpl_key))

    tmpl_value = await cg.templatable(config[CONF_VALUE], args, cg.std_string)
    cg.add(var.set_value(tmpl_value))

    if CONF_HOST in config:
        tmpl_host = await cg.templatable(config[CONF_HOST], args, cg.std_string)
        cg.add(var.set_host(tmpl_host))

    return var