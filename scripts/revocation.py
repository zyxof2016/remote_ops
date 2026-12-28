"""Revoke a test certificate on a disposable CA. Never used by the production signing tool."""

import socket
import ssl
import subprocess

from authority import acl, sign


def check_tls(mqtt, creds, revoked):
    ctx = ssl.create_default_context(cafile=mqtt["MQTT_CA"])
    ctx.load_cert_chain(creds["MQTT_CERT"], creds["MQTT_KEY"])
    # The TLS 1.2 handshake reports the peer's certificate decision before connect returns.
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection(("127.0.0.1", int(mqtt["MQTT_PORT"])), timeout=3) as sock:
        try:
            with ctx.wrap_socket(sock, server_hostname="127.0.0.1"):
                assert not revoked, "revoked certificate accepted"
        except ssl.SSLError as e:
            assert revoked and e.reason == "SSLV3_ALERT_CERTIFICATE_REVOKED", e


def replace_policy(m, main, dev, change, epoch, creds, next_creds, broker, mqtt, start, stop):
    root = m.root
    assert root.name.startswith("ops-demo-") and mqtt["MQTT_HOST"] == "127.0.0.1"
    conf, crl, key, pub = [root / n for n in ["issuer.cnf", "test.crl", "attest.key", "attest.der"]]
    ca = root / "ca.crt"
    if not conf.exists():
        (root / "ca-index").write_text("")
        conf.write_text(f"""[ca]
default_ca=issuer
[issuer]
database={root}/ca-index
private_key={root}/ca.key
certificate={ca}
default_md=sha256
default_crl_days=1
""")
        m.run("openssl", "genpkey", "-algorithm", "Ed25519", "-out", key)
        m.run("openssl", "pkey", "-in", key, "-pubout", "-outform", "DER", "-out", pub)
        with (root / "mosquitto.conf").open("a") as config:
            config.write(f"crlfile {crl}\n")

    def issue(*args):
        m.run("openssl", "ca", "-batch", "-config", conf, *args, stderr=subprocess.DEVNULL)

    issue("-revoke", creds["MQTT_CERT"], "-crl_reason", "cessationOfOperation")
    issue("-gencrl", "-out", crl)
    active = {main: 1}
    if next_creds:
        active[dev] = epoch + 1
    policy = root / "acl"
    # Drain by stopping only our own disposable broker. This also evicts established sessions.
    stop(broker)
    assert broker.poll() is not None
    policy.write_text(acl(active))
    broker = start("mosquitto", "-c", root / "mosquitto.conf")

    def handshake():
        check_tls(
            mqtt,
            next_creds or {"MQTT_CERT": root / (main + ".crt"), "MQTT_KEY": root / (main + ".key")},
            False,
        )
        return True

    m.wait(handshake, 20)
    check_tls(mqtt, creds, True)
    request = {
        "org_id": "org_01",
        "device_id": dev,
        "change_id": change,
        "kind": "rotate" if next_creds else "quarantine",
        "reference": f"drill_{epoch}",
        "connections_drained": True,
        "ca_file": ca,
        "crl_file": crl,
        "acl_file": policy,
        "active": active,
        "revoked": [{"certificate": creds["MQTT_CERT"], "epoch": epoch}],
    }
    if next_creds:
        request["replacement"] = {"certificate": next_creds["MQTT_CERT"], "epoch": epoch + 1}
    destination = root / f"proof{epoch}"
    sign(request, key, destination)
    return broker, {
        "OPS_BROKER_ISSUER": str(ca),
        "OPS_BROKER_EVIDENCE_FILE": str(destination / "statement.json"),
        "OPS_BROKER_PUBLIC_KEY": str(pub),
        "OPS_BROKER_SIGNATURE": str(destination / "statement.sig"),
        "OPS_CHANGE_ID": change,
    }
