"""Build self-contained first-install ZIPs, with no device secrets or CA private keys."""

import argparse
import base64
import os
import io
import json
from pathlib import Path
import re
from urllib.parse import urlsplit
import zipfile

from distribute import TARGETS, ROOT, architecture, binary_name, digest, version


def make_bundle(target, origin, out):
    bindir = ROOT / "target" / TARGETS[target] / "release"
    win = target == "windows_x86_64"
    agent = binary_name(target)
    helper = "ops-enroll.exe" if win else "ops-enroll"
    files = {name: (bindir / name).read_bytes() for name in [agent, helper]}
    if any(
        architecture(data) != target or len(data) < 1000000 for data in files.values()
    ):
        raise ValueError("missing or incorrect binary for " + target)
    pin = ""
    if os.environ.get("OPS_UPDATE_PUBLIC_KEY"):
        der = Path(os.environ["OPS_UPDATE_PUBLIC_KEY"]).read_bytes()
        if len(der)!=44 or der[:12]!=bytes.fromhex("302a300506032b6570032100"):
            raise ValueError("invalid permit SPKI")
        pin = base64.b64encode(der).decode("ascii")
    scripts = ["install.cmd", "install.ps1"] if win else ["install.sh"]
    for file in scripts:
        text = (ROOT / "deploy/enrollment" / file).read_text()
        text = (
            text.replace("@AGENT@", digest(files[agent]))
            .replace("@HELPER@", digest(files[helper]))
            .replace("@ARCH@", "x86_64" if target == "linux_x86_64" else "aarch64")
            .replace("@ORIGIN@", origin)
            .replace("@VERSION@", version())
            .replace("@UPDATE_PIN@", pin)
        )
        files[file] = (text.replace("\n", "\r\n") if win else text).encode()
    instruction = (
        "以管理员身份运行 install.cmd。需允许执行受信的本地 PowerShell 脚本。"
        if win
        else "进入解压目录执行 sudo bash install.sh。仅当前用户可用 bash install.sh --user，需启用用户 systemd。"
    )
    if pin:
        instruction += (" 存量迁移使用 .\\install.ps1 -CheckOnly 检查，随后 .\\install.ps1 -Migrate。" if win
                        else " 存量系统服务先运行 sudo bash install.sh --check，再运行 sudo bash install.sh --migrate。")
        instruction += " 系统级安装会启用自动更新检查，仅在审批通过且维护窗口有效时切换。"
    files["README.txt"] = (
        f"Remote Ops {version()} · {target}\n{origin}/console\n"
        f"首次安装请先解压全部文件。{instruction}\n"
        "在台账生成一次性激活码。安装时输入，切勿写进命令行或日志。\n"
        "若兑换时网络中断，保留原目录，重试相同安装包，可在 24 小时内按回车恢复。\n"
        "完成后核对心跳与监控指标。切勿复制身份目录或重复登记同一台设备。\n"
    ).encode("utf-8-sig")
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        for name, raw in files.items():
            info = zipfile.ZipInfo(name)
            info.external_attr = (
                0o100755 if name in (agent, helper, "install.sh") else 0o100644
            ) << 16
            archive.writestr(
                info, raw, compress_type=zipfile.ZIP_DEFLATED, compresslevel=6
            )
    (out / (target + ".zip")).write_bytes(data.getvalue())
    return digest(data.getvalue())


def build(origin, port, out):
    url = urlsplit(origin)
    if (
        not re.fullmatch(r"https://[a-z0-9.-]+(:[1-9][0-9]{0,4})?", origin)
        or not url.hostname
        or not 1 <= port <= 65535
        or url.port == 443
    ):
        raise ValueError(
            "use a canonical HTTPS origin without a path, and a valid MQTT port"
        )
    out.mkdir(mode=0o755, parents=True)
    packages = {target: make_bundle(target, origin, out) for target in TARGETS}
    cfg = dict(
        directory="/data/remote-ops/current/installers",
        socket="/run/remote-ops-issuer/issue.sock",
        origin=origin,
        host=url.hostname,
        port=port,
        version=version(),
        packages=packages,
    )
    (out / "config.json").write_text(json.dumps(cfg, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("origin")
    parser.add_argument("mqtt_port", type=int)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    build(args.origin, args.mqtt_port, args.out)
