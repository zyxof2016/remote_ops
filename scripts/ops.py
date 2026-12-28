"""Remote Ops 本地体验、首台接入和只读检查。不会修改服务、数据库或 Broker。"""

import argparse
import datetime as dt
import http.client
import ipaddress
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
TARGETS = {"linux_x86_64", "linux_arm64", "windows_x86_64"}
FORMAT = "remote-ops-enrollment-v1"
ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
DEVICE = re.compile(r"dev_[a-f0-9]{32}")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def doctor():
    require(
        sys.platform == "linux" and (HERE / "demo.py").exists(), "请在 Linux 或 WSL 的源码目录运行本地体验。"
    )
    import demo

    required = demo.prepare_tools(inspect=True)
    ok = True
    for name in ["cargo", "rustc", "cc", *required]:
        path = shutil.which(name)
        if not path:
            pkg = {
                "cargo": "Rust 1.90+",
                "rustc": "Rust 1.90+",
                "cc": "build-essential",
                "mosquitto": "mosquitto",
                "openssl": "openssl",
            }.get(name, "postgresql-16")
            print(f"[缺少] {name}，请安装 {pkg} 并检查 PATH")
            ok = False
            continue
        try:
            result = subprocess.run(
                [path, "version" if name == "openssl" else "-h" if name == "mosquitto" else "--version"],
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=12,
            )
            # Mosquitto 2.0 exits with 3 even when displaying valid help.
            require(result.returncode == 0 or (name == "mosquitto" and result.returncode == 3), "")
            info = result.stdout.splitlines()[0]
            if name == "rustc":
                require(
                    tuple(map(int, info.split()[1].split(".")[:2])) >= (1, 90), "需要 Rust 1.90 或更新版本"
                )
            elif name == "openssl":
                require(info.startswith("OpenSSL 3."), "演练需要 OpenSSL 3")
            elif name == "mosquitto":
                require("version 2." in info, "演练需要 Mosquitto 2")
            elif name in ("initdb", "pg_ctl", "psql"):
                require(" 16." in info, "演练请使用 PostgreSQL 16 工具")
            print(f"[通过] {name} · {info}")
        except ValueError as error:
            print(f"[检查] {name} · {error or '工具版本检查失败'}")
            ok = False
        except (IndexError, OSError, subprocess.SubprocessError):
            print(f"[检查] {name} 无法运行或版本不匹配，请核对工具版本与动态库")
            ok = False
    require(ok, "本地依赖检查未通过，修复以上项目后重试。")
    print("本地体验依赖已就绪。启动命令为 python3 scripts/ops.py demo")


def preview():
    doctor()
    print("正在构建工作区，首次运行可能需要下载 Rust 依赖。", flush=True)
    subprocess.run(["cargo", "build", "--workspace", "--locked"], cwd=ROOT, check=True)
    print("正在启动隔离数据库、Broker 和本机采集器…", flush=True)
    # Keep diagnostic output local. The temporary account file is never printed by this launcher.
    with (
        tempfile.TemporaryFile(mode="w+t") as log,
        subprocess.Popen(
            [sys.executable, "-Bu", HERE / "demo.py", "--preview"],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=log,
            text=True,
            start_new_session=True,
        ) as child,
    ):
        try:
            for line in child.stdout:
                if line.startswith("管理控制台 "):
                    print("\n" + line.strip())
                    print("admin 管理设备 · duty 值班 · review 复核 · observer 只读")
                    print("首次采样需等待完整窗口。按 Ctrl+C 停止并清理临时数据。", flush=True)
                elif line.startswith(("运行地址 ", "[通过]", "[关注]", "[异常]")):
                    print(line.strip(), flush=True)
            if child.wait():
                log.seek(0)
                print("\n".join(log.read().splitlines()[-12:]), file=sys.stderr)
                raise ValueError("本地体验未启动，请根据最后一条错误核对依赖、端口和目录权限。")
        except KeyboardInterrupt:
            import signal

            if child.poll() is None:
                child.send_signal(signal.SIGINT)
            child.wait()
            print("\n体验环境已停止。")


def host_ok(host):
    if not host or host.lower().rstrip(".").endswith(".invalid"):
        return False
    try:
        ipaddress.ip_address(host)
        return "%" not in host
    except ValueError:
        return (
            len(host) <= 253
            and not re.fullmatch("[0-9.]+", host)
            and all(
                re.fullmatch("[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", part)
                for part in host.split(".")
            )
        )


def certificate(leaf, ca, identity):
    require(shutil.which("openssl"), "请先安装 OpenSSL 3。")
    for path in (leaf, ca):
        require(path.is_file() and path.stat().st_size < 65536, "请检查客户端公钥证书和 CA 文件是否存在。")
        raw = path.read_bytes()
        require(
            raw.count(b"BEGIN CERTIFICATE") == 1 and b"PRIVATE KEY" not in raw,
            "请分别提供单张 PEM 公钥证书，不要在文件中包含私钥。",
        )

    def openssl(*args):
        try:
            return subprocess.check_output(
                ["openssl", *args],
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=10,
                env={**os.environ, "LC_ALL": "C"},
            )
        except subprocess.SubprocessError:
            raise ValueError("证书校验失败，请核对签发 CA、客户端用途、有效期及系统时间。") from None

    openssl("verify", "-trusted", ca, "-purpose", "sslclient", leaf)
    details = openssl(
        "x509", "-in", leaf, "-noout", "-subject", "-nameopt", "RFC2253", "-serial", "-enddate"
    ).splitlines()
    require(
        len(details) == 3 and details[0] == "subject=CN=" + identity, "客户端证书 CN 与该设备和代次不一致。"
    )
    serial = details[1].partition("=")[2]
    require(re.fullmatch("[0-9a-fA-F]{1,64}", serial) and int(serial, 16) > 0, "证书序号无效。")
    expiry = dt.datetime.fromtimestamp(
        ssl.cert_time_to_seconds(details[2].partition("=")[2]), dt.timezone.utc
    )
    return f"{int(serial, 16):X}", expiry


def prepare(request, ca, cert, host, port, version, out):
    require(not out.exists() and not out.is_symlink(), "输出目录已存在，请改用新目录，避免覆盖已部署的配置。")
    require(request.stat().st_size <= 8192, "接入单过大，请从设备台账重新下载。")
    data = json.loads(request.read_bytes())
    require(
        isinstance(data, dict)
        and set(data) == {"format", "org_id", "device_id", "target", "asset_code", "epoch"}
        and data["format"] == FORMAT
        and type(data["epoch"]) is int
        and data["epoch"] == 1
        and all(isinstance(data[k], str) for k in ["device_id", "org_id", "target", "asset_code"])
        and DEVICE.fullmatch(data["device_id"])
        and ID.fullmatch(data["org_id"])
        and data["target"] in TARGETS
        and 0 < len(data["asset_code"].strip()) <= 64,
        "接入单格式或身份无效，仅支持从待启用设备下载的首代接入单。",
    )
    require(host_ok(host) and 1 <= port <= 65535, "请填写实际 Broker 域名或 IP，以及 1 至 65535 的端口。")
    require(
        re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", version, re.ASCII),
        "请填写已验签的 Agent 版本，例如 0.2.2。",
    )
    device = data["device_id"]
    serial, expires = certificate(cert, ca, device)
    deploy = "initial_" + device[4:]
    windows = data["target"] == "windows_x86_64"
    base = HERE / "deploy" if (HERE / "deploy").is_dir() else ROOT / "deploy"
    template = base / ("windows-agent.env.example" if windows else "agent.env.example")
    values = {"OPS_DEVICE_ID": device, "OPS_DEPLOYMENT_ID": deploy, "MQTT_HOST": host, "MQTT_PORT": str(port)}
    lines = []
    for line in template.read_text(encoding="utf8").splitlines():
        key = line.partition("=")[0]
        if key in values:
            line = key + "=" + values.pop(key)
        if line and not line.startswith("#"):
            lines.append(line)
    require(not values and "OPS_IDENTITY_EPOCH=1" in lines, "部署模板不完整，请核对交付包。")
    provision = {
        "OPS_ORG_ID": data["org_id"],
        "OPS_DEVICE_ID": device,
        "OPS_TARGET": data["target"],
        "OPS_DEPLOYMENT_ID": deploy,
        "OPS_AGENT_VERSION": version,
        "OPS_CERT_SERIAL": serial,
        "OPS_CERT_EXPIRES": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    # Emit only allowlisted, validated scalar values. No shell evaluation or handling of private keys.
    require(all(re.fullmatch("[A-Za-z0-9_.:-]+", v) for v in provision.values()), "管理参数含不支持的字符。")
    out.mkdir(mode=0o700)
    for name, contents in (
        ("agent.env", "\n".join(lines)),
        ("provision.env", "\n".join("export " + k + "=" + v for k, v in provision.items())),
    ):
        with (out / name).open("x", encoding="utf8", newline="\n") as f:
            f.write(contents + "\n")
    print("请与台账核对组织、设备、目标平台和证书序号。")
    print(data["org_id"], device, data["target"], serial)
    print("配置已写入", out)
    print("仅把 agent.env 用于设备。管理端核对 Broker ACL 和持钥证明后再使用 provision.env。尚未执行预置。")


def read_env(path):
    values = {}
    for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        k, eq, v = line.partition("=")
        require(
            eq and re.fullmatch("[A-Z][A-Z0-9_]*", k) and k not in values,
            f"第 {number} 行格式不正确或键名重复。每行只允许一条 KEY=value。",
        )
        if len(v) >= 2 and v[0] in ("'", '"') and v[-1] == v[0]:
            v = v[1:-1]
        require(
            k
            in {
                "OPS_STATE_DIR",
                "OPS_DEVICE_ID",
                "OPS_DEPLOYMENT_ID",
                "OPS_IDENTITY_EPOCH",
                "OPS_PROFILE_FILE",
                "OPS_PROBES",
                "OPS_PROBE_INTERVAL_SECS",
                "MQTT_HOST",
                "MQTT_PORT",
                "MQTT_CA",
                "MQTT_CERT",
                "MQTT_KEY",
            },
            f"第 {number} 行不是 Agent 配置项，请移除无关配置和管理凭据。",
        )
        values[k] = v
    return values


def check_agent(path, issuer=None):
    env = read_env(path)
    errors = []

    def check(ok, text):
        if not ok:
            errors.append(text)

    for key in (
        "OPS_DEVICE_ID",
        "OPS_DEPLOYMENT_ID",
        "OPS_STATE_DIR",
        "MQTT_HOST",
        "MQTT_PORT",
        "MQTT_CA",
        "MQTT_CERT",
        "MQTT_KEY",
    ):
        check(env.get(key) and not env[key].startswith("replace_"), key + " 缺失或尚未替换模板值")
    device = env.get("OPS_DEVICE_ID", "")
    check(DEVICE.fullmatch(device), "OPS_DEVICE_ID 请使用控制台分配的设备 ID")
    check(
        ID.fullmatch(env.get("OPS_DEPLOYMENT_ID", "")),
        "OPS_DEPLOYMENT_ID 应为 1 至 64 位英文、数字、下划线或短横线",
    )
    check(host_ok(env.get("MQTT_HOST", "")), "MQTT_HOST 请填写实际域名或 IP，不带协议和端口")
    for name, default, low, high in [
        ("MQTT_PORT", "", 1, 65535),
        ("OPS_IDENTITY_EPOCH", "1", 1, 2**53 - 1),
        ("OPS_PROBE_INTERVAL_SECS", "30", 5, 30),
    ]:
        v = env.get(name, default)
        check(
            re.fullmatch(r"[0-9]{1,19}", v) and low <= int(v) <= high, f"{name} 必须在 {low} 至 {high} 之间"
        )
    try:
        probes = json.loads(env.get("OPS_PROBES", "{}"))
        require(isinstance(probes, dict) and len(probes) <= 32, "")
        for k, v in probes.items():
            require(isinstance(v, str) and ID.fullmatch(k), "")
            u = urlsplit(v)
            require(
                u.scheme == "http"
                and not (u.username or u.password or u.query or u.fragment)
                and u.hostname
                and ipaddress.ip_address(u.hostname).is_loopback
                and (u.port is None or u.port > 0),
                "",
            )
    except ValueError:
        errors.append("OPS_PROBES 请使用最多 32 个本机回环 HTTP 地址，不含认证、查询或片段")
    if env.get("OPS_PROFILE_FILE"):
        errors.append("检测到版本化配置。此命令仅检查首次接入，已发布设备请按原发布清单核验 profile.json")
    if errors:
        raise ValueError("\n".join(errors))
    epoch = int(env.get("OPS_IDENTITY_EPOCH", "1"))
    ca, leaf, key = (Path(env[n]) for n in ["MQTT_CA", "MQTT_CERT", "MQTT_KEY"])
    for file in (ca, leaf, key):
        require(
            file.is_absolute() and file.is_file(), "请在目标设备上检查证书和密钥的绝对路径、文件及读取权限。"
        )
    try:
        trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        trust.load_verify_locations(cafile=ca)
        require(trust.cert_store_stats()["x509_ca"] > 0, "MQTT_CA 中没有可用的 CA 证书。")
    except OSError:
        raise ValueError("MQTT_CA 证书无法读取，请检查 Broker 的 CA 文件。") from None
    _, expiry = certificate(leaf, issuer or ca, device if epoch == 1 else device + ".e" + str(epoch))
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_cert_chain(leaf, key, password=b"")
    except (OSError, ValueError):
        raise ValueError("MQTT_KEY 与证书不匹配、无法读取或需要密码，请在设备本机核实。") from None
    state = Path(env["OPS_STATE_DIR"])
    require(state.is_absolute(), "OPS_STATE_DIR 必须是本机绝对路径。")
    if state.exists():
        require(
            state.is_dir() and os.access(state, os.W_OK | os.X_OK),
            "当前用户不能写入状态目录，请核实服务用户权限。",
        )
    else:
        print("[待核实] 状态目录尚未建立，请在服务启动后用服务账号核实权限。")
    print("[通过] 配置格式、证书身份、证书链和本机私钥匹配。证书到期", expiry.isoformat())
    print("尚未检查网络、Broker ACL、撤销状态、服务账户或遥测入库。")


def status(port, detailed):
    require(1 <= port <= 65535, "请指定本机服务的 HTTP 端口。")

    def get(path, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            connection.request("GET", path, headers=headers or {})
            response = connection.getresponse()
            return response.status, response.read(32768).decode("utf8", errors="replace")
        except (OSError, http.client.HTTPException) as exc:
            raise ValueError("本机服务无响应，请核对 OPS_LISTEN、端口和 ops-server 进程。") from exc
        finally:
            connection.close()

    require(get("/livez")[0] == 200, "存活检查未通过，请核对平台进程和本机端口。")
    print("[通过] 平台 HTTP 进程可访问")
    ready = get("/readyz")[0] == 200
    print("[通过] 平台已就绪" if ready else "[异常] 未就绪，请核对 PostgreSQL 和 MQTT 订阅状态。")
    if detailed:
        token = os.getenv("OPS_METRICS_TOKEN", "")
        require(
            len(token) >= 32 and token.isascii() and token.isprintable(),
            "请从本机服务配置安全注入 OPS_METRICS_TOKEN。",
        )
        code, body = get("/metrics", {"Authorization": "Bearer " + token})
        require(code == 200, "指标读取失败，请核对抓取令牌与指标端点。")
        values = {k: int(v) for k, v in re.findall(r"^(ops_[a-z0-9_]+) ([0-9]+)$", body, re.MULTILINE)}
        require(values.get("ops_db_up") == 1, "数据库查询失败，请核对连接池、数据库服务和权限。")
        print("[通过] PostgreSQL 可查询")
        require(values.get("ops_mqtt_up") == 1, "尚无活动 MQTT 接收者，请核对接入租约、证书和订阅 ACL。")
        print(
            "[通过] MQTT 已订阅，本机为" + ("接收实例" if values.get("ops_mqtt_leader") == 1 else "备用实例")
        )
        for k, title in [
            ("notification_due", "到期排队通知"),
            ("notification_failed_24h", "24 小时内失败或结果未知的通知"),
            ("operations_unconfirmed", "待核实操作"),
            ("partitions_missing", "缺失分区"),
        ]:
            n = values.get("ops_" + k)
            require(n is not None, "指标不完整，请核对平台版本。")
            print("[关注]" if n else "[正常]", title, n)
        require(values["ops_partitions_missing"] == 0, "请由维护人员检查并续建分区。")
    require(ready, "恢复依赖后请再次检查，并在台账核对实际设备数据。")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="cmd", required=True)
    commands.add_parser("doctor", help="检查本地演示所需依赖")
    commands.add_parser("demo", help="构建并启动隔离体验环境")
    live = commands.add_parser("status", help="检查本机 HTTP 存活与就绪状态")
    live.add_argument("--port", type=int, default=8080, help="127.0.0.1 上的服务端口，默认 8080")
    live.add_argument("--metrics", action="store_true", help="使用环境中的抓取令牌读取本机平台指标")
    setup = commands.add_parser("prepare", help="从接入单生成首台设备配置及独立管理参数")
    setup.add_argument("request", type=Path, help="控制台接入单 JSON")
    for name in ["ca", "cert", "out"]:
        setup.add_argument(
            "--" + name,
            type=Path,
            required=True,
            help={"ca": "直接签发客户端的 CA", "cert": "公钥证书", "out": "新目录"}[name],
        )
    setup.add_argument("--host", required=True, help="MQTT 域名或 IP")
    setup.add_argument("--port", default=8883, type=int)
    setup.add_argument("--version", required=True, help="部署包版本")
    local = commands.add_parser("check", help="在设备本机只读检查首次接入配置")
    local.add_argument("file", type=Path)
    local.add_argument("--issuer", type=Path, help="客户端签发 CA，默认使用 MQTT_CA")
    a = parser.parse_args()
    if a.cmd == "doctor":
        doctor()
    elif a.cmd == "demo":
        preview()
    elif a.cmd == "status":
        status(a.port, a.metrics)
    elif a.cmd == "prepare":
        prepare(a.request, a.ca, a.cert, a.host, a.port, a.version, a.out)
    elif a.cmd == "check":
        check_agent(a.file, a.issuer)


if __name__ == "__main__":
    os.umask(0o077)
    sys.dont_write_bytecode = True
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("未完成", error, file=sys.stderr)
        sys.exit(1)
