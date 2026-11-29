#!/usr/bin/env python3
"""AWG-Relay: scoped IPv4 UDP DNAT/SNAT, without VPN keys or global flushes."""
import argparse
import contextlib
import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile

VERSION = "1.0.0"
PROJECT = "AWG-Relay"
CHAINS = {"nat": ["AWG_RELAY_PRE", "AWG_RELAY_POST"], "filter": ["AWG_RELAY_FWD"]}
HOOKS = [("filter", "FORWARD", "AWG_RELAY_FWD"),
         ("nat", "POSTROUTING", "AWG_RELAY_POST"),
         ("nat", "PREROUTING", "AWG_RELAY_PRE")]
CONFIG = Path(os.environ.get("AWG_RELAY_CONFIG", "/etc/awg-relay/config.json"))
STATE = Path(os.environ.get("AWG_RELAY_STATE_DIR", "/var/lib/awg-relay"))
NAME = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z")
IFACE = re.compile(r"[a-zA-Z0-9_.:-]{1,15}\Z")
HOST = re.compile(r"(?=.{1,253}\Z)[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?\Z")


class Error(Exception):
    pass


def run(args, *, text=None, check=True):
    p = subprocess.run(args, input=text, text=True, capture_output=True, timeout=30)
    if check and p.returncode:
        raise Error(f"{' '.join(args[:4])}: {p.stderr.strip() or p.stdout.strip()}")
    return p


def atomic(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(prefix=".awg-relay-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


@contextlib.contextmanager
def locked():
    import fcntl
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (STATE / "lock").open("a") as f:
        os.chmod(STATE / "lock", 0o600)
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def host(value):
    value = str(value).strip().lower().rstrip(".")
    if not HOST.fullmatch(value) or ".." in value:
        raise Error("Нужен IPv4 или DNS-имя без URL, порта и пути")
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        if all(c.isdigit() or c == "." for c in value):
            raise Error("Некорректный IPv4")
        if any(len(label) > 63 or label.startswith("-") or label.endswith("-") for label in value.split(".")):
            raise Error("Некорректное DNS-имя")
    return value


def validate(cfg):
    if not isinstance(cfg, dict) or set(cfg) != {"schema", "profiles"} or type(cfg["schema"]) is not int or cfg["schema"] != 1:
        raise Error("Неподдерживаемый формат конфигурации")
    if not isinstance(cfg["profiles"], list) or len(cfg["profiles"]) > 64:
        raise Error("Допускается до 64 направлений")
    names, ports = set(), set()
    fields = {"name", "listen_ip", "listen_port", "target_host", "target_port", "interface",
              "public_host", "allow_from", "allow_private"}
    for p in cfg["profiles"]:
        if not isinstance(p, dict) or set(p) != fields:
            raise Error("Неизвестные или пропущенные поля направления")
        if not isinstance(p["name"], str) or not NAME.fullmatch(p["name"]) or p["name"] in names:
            raise Error("Имя: a-z, цифры, _ и -, до 32 символов; без повторов")
        names.add(p["name"])
        if not isinstance(p["listen_ip"], str):
            raise Error("listen_ip должен быть строкой IPv4")
        try:
            address = ipaddress.IPv4Address(p["listen_ip"])
        except (ValueError, TypeError, ipaddress.AddressValueError):
            raise Error("listen_ip должен быть IPv4")
        if address.is_multicast or address.is_loopback or address.is_link_local or int(address) == 0xffffffff:
            raise Error("Недопустимый адрес входа")
        for key in ["listen_port", "target_port"]:
            if type(p[key]) is not int or not 1 <= p[key] <= 65535:
                raise Error("Порт должен быть числом от 1 до 65535")
        if p["listen_port"] in ports:
            raise Error("Каждому направлению нужен отдельный входящий UDP-порт")
        ports.add(p["listen_port"])
        if not isinstance(p["interface"], str) or (p["interface"] != "auto" and not IFACE.fullmatch(p["interface"])):
            raise Error("Некорректный сетевой интерфейс")
        if host(p["target_host"]) != p["target_host"]:
            raise Error("Ненормализованное имя target_host")
        if p["public_host"] and host(p["public_host"]) != p["public_host"]:
            raise Error("Некорректный public_host")
        if type(p["allow_private"]) is not bool:
            raise Error("allow_private должен быть boolean")
        if not isinstance(p["allow_from"], list) or not 1 <= len(p["allow_from"]) <= 32:
            raise Error("allow_from: от 1 до 32 IPv4-сетей")
        try:
            for item in p["allow_from"]:
                if not isinstance(item, str):
                    raise ValueError("CIDR must be a string")
                ipaddress.IPv4Network(item)
        except (ValueError, TypeError):
            raise Error("Некорректная IPv4-сеть allow_from")
    return cfg


def load():
    if not CONFIG.exists():
        return {"schema": 1, "profiles": []}
    if CONFIG.stat().st_size > 131072:
        raise Error("Конфигурация слишком большая")
    return validate(json.loads(CONFIG.read_text(encoding="utf-8")))


def local_addresses():
    rows = json.loads(run(["ip", "-j", "-4", "addr", "show"]).stdout)
    return {a["local"] for i in rows for a in i.get("addr_info", [])}


def resolve(p, old=None):
    try:
        values = sorted({i[4][0] for i in socket.getaddrinfo(p["target_host"], p["target_port"], socket.AF_INET, socket.SOCK_DGRAM)})
    except socket.gaierror as e:
        raise Error(f"DNS {p['target_host']}: {e}")
    for value in values:
        ip = ipaddress.IPv4Address(value)
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or int(ip) == 0xffffffff:
            raise Error(f"Недопустимый IP назначения: {value}")
        if not ip.is_global and not p["allow_private"]:
            raise Error(f"Непубличный IP {value}; для своей лаборатории используйте --allow-private")
    if not values:
        raise Error("Нет IPv4-адресов назначения")
    return old if old in values else values[0]


def environment(check_native=True):
    for cmd in ["ip", "iptables", "iptables-restore", "iptables-save", "conntrack", "sysctl", "ss"]:
        if not shutil.which(cmd):
            raise Error(f"Не установлена зависимость: {cmd}")
    if not check_native:
        return
    if shutil.which("nft"):
        p = run(["nft", "-j", "list", "ruleset"], check=False)
        if p.returncode:
            raise Error("Не удалось проверить nftables")
        for row in json.loads(p.stdout).get("nftables", []):
            c = row.get("chain", {})
            if c.get("hook") == "forward" and (c.get("family"), c.get("table"), c.get("name")) != ("ip", "filter", "FORWARD"):
                raise Error("Обнаружен отдельный native nftables FORWARD. Сначала согласуйте разрешения с этим firewall; AWG-Relay его не обходит.")
            if c.get("type") == "nat" and c.get("hook") and not (c.get("family") == "ip" and c.get("table") == "nat" and c.get("name") in ("PREROUTING", "POSTROUTING", "INPUT", "OUTPUT")):
                raise Error("Обнаружен отдельный native nftables NAT. Автоматическое совмещение не выполняется.")
    elif "nf_tables" in run(["iptables", "--version"]).stdout:
        print("Примечание: nft не установлен; native nftables вне iptables не проверен. См. README.", file=sys.stderr)


def save_rules(table):
    return run(["iptables-save", "-t", table]).stdout


def owned_snapshot():
    result = {}
    for table, chains in CHAINS.items():
        text = save_rules(table)
        existing = [c for c in chains if any(line.startswith(":" + c + " ") for line in text.splitlines())]
        rules = [line for line in text.splitlines() if any(line.startswith("-A " + c + " ") for c in chains)]
        result[table] = {"chains": existing, "rules": rules}
    return result


def fingerprint():
    return hashlib.sha256(json.dumps(owned_snapshot(), sort_keys=True).encode()).hexdigest()


def check_ports(profiles):
    occupied = set()
    for line in run(["ss", "-H", "-l", "-u", "-n", "-4"]).stdout.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[3].rsplit(":", 1)[-1].isdigit():
            occupied.add(int(parts[3].rsplit(":", 1)[-1]))
    nat = save_rules("nat")
    for p in profiles:
        port = p["listen_port"]
        if port in occupied:
            raise Error(f"UDP-порт {port} уже занят локальным процессом")
        for line in nat.splitlines():
            if line.startswith(tuple("-A " + c + " " for c in CHAINS["nat"])):
                continue
            if "-p udp " not in line or not re.search(r"-j (DNAT|REDIRECT)\b", line):
                continue
            m = re.search(r"--dports? ([0-9,:]+)", line)
            if m:
                for token in m[1].split(","):
                    lo, _, hi = token.partition(":")
                    if int(lo) <= port <= int(hi or lo):
                        raise Error(f"UDP-порт {port} уже используется другим DNAT/REDIRECT (например Docker)")


def materialize(cfg, old):
    local = local_addresses()
    result = []
    for p in cfg["profiles"]:
        row = dict(p)
        row["target_ip"] = resolve(p, next((x["target_ip"] for x in old if x["name"] == p["name"]), None))
        if row["target_ip"] in local or row["target_ip"] == p["public_host"]:
            raise Error("Назначение совпадает с российским сервером: возможна петля")
        if p["listen_ip"] != "0.0.0.0" and p["listen_ip"] not in local:
            raise Error(f"Адрес входа {p['listen_ip']} не назначен серверу; за NAT используйте 0.0.0.0")
        if p["interface"] == "auto":
            route = json.loads(run(["ip", "-j", "-4", "route", "get", row["target_ip"]]).stdout)
            row["interface"] = route[0]["dev"]
        if not IFACE.fullmatch(row["interface"]) or row["interface"] == "lo":
            raise Error("Нужен внешний интерфейс")
        run(["ip", "link", "show", "dev", row["interface"]])
        result.append(row)
    return result


def ct_match(p):
    return (f"-m conntrack --ctstate DNAT --ctorigdstport {p['listen_port']}" +
            (f" --ctorigdst {p['listen_ip']}" if p["listen_ip"] != "0.0.0.0" else ""))


def render(profiles):
    nat, filt = [], []
    for p in profiles:
        dst, port, iface = p["target_ip"], p["target_port"], p["interface"]
        local = f"-d {p['listen_ip']}" if p["listen_ip"] != "0.0.0.0" else "-m addrtype --dst-type LOCAL"
        for cidr in p["allow_from"]:
            nat.append(f"-A AWG_RELAY_PRE -i {iface} {local} -p udp --dport {p['listen_port']} -s {cidr} -j DNAT --to-destination {dst}:{port}")
        nat.append(f"-A AWG_RELAY_POST -p udp -d {dst} --dport {port} {ct_match(p)} --ctdir ORIGINAL -j MASQUERADE")
        filt.append(f"-A AWG_RELAY_FWD -i {iface} -p udp -d {dst} --dport {port} {ct_match(p)} --ctdir ORIGINAL -j ACCEPT")
        filt.append(f"-A AWG_RELAY_FWD -o {iface} -p udp -s {dst} --sport {port} {ct_match(p)} --ctdir REPLY -j ACCEPT")
    lines = []
    for table, rules in [("nat", nat), ("filter", filt)]:
        lines += ["*" + table] + [":" + c + " - [0:0]" for c in CHAINS[table]]
        lines += ["-F " + c for c in CHAINS[table]] + rules + ["COMMIT"]
    return "\n".join(lines) + "\n"


def hook_exists(table, parent, child):
    return run(["iptables", "-w", "5", "-t", table, "-C", parent, "-j", child], check=False).returncode == 0


def unhook():
    for table, parent, child in reversed(HOOKS):
        while hook_exists(table, parent, child):
            run(["iptables", "-w", "5", "-t", table, "-D", parent, "-j", child])


def ensure_hooks():
    for table, parent, child in HOOKS:
        lines = run(["iptables", "-w", "5", "-t", table, "-S", parent]).stdout.splitlines()
        first = next((x for x in lines if x.startswith("-A ")), "")
        if first != f"-A {parent} -j {child}":
            while hook_exists(table, parent, child):
                run(["iptables", "-w", "5", "-t", table, "-D", parent, "-j", child])
            run(["iptables", "-w", "5", "-t", table, "-I", parent, "1", "-j", child])


def restore(snapshot):
    lines = []
    for table, chains in CHAINS.items():
        lines += ["*" + table] + [":" + c + " - [0:0]" for c in chains]
        lines += ["-F " + c for c in chains] + snapshot[table]["rules"] + ["COMMIT"]
    run(["iptables-restore", "-w", "5", "--noflush"], text="\n".join(lines) + "\n")


def expire(p):
    # Never flush the conntrack table: match our previous DNAT tuple only.
    args = ["conntrack", "-D", "-p", "udp", "--dport", str(p["listen_port"]), "--dst-nat", p["target_ip"]]
    if p["listen_ip"] != "0.0.0.0":
        args += ["--orig-dst", p["listen_ip"]]
    result = run(args, check=False)
    if result.returncode not in (0, 1):
        raise Error("Не удалось удалить старое сопоставление conntrack; переподключите клиента: " + result.stderr.strip())


def read_state():
    path = STATE / "applied.json"
    return json.loads(path.read_text()) if path.exists() else {"profiles": []}


def apply(cfg):
    environment(check_native=bool(cfg["profiles"]))
    before = owned_snapshot()
    owner = STATE / "owner.json"
    if not owner.exists() and any(s["chains"] for s in before.values()):
        raise Error("Цепочки AWG_RELAY уже существуют без метки владельца. Ничего не изменено.")
    old_state = read_state()
    profiles = materialize(cfg, old_state["profiles"])
    check_ports(profiles)
    text = render(profiles)
    digest = hashlib.sha256(text.encode()).hexdigest()
    if profiles and (old_state.get("digest") != digest or old_state.get("fingerprint") != fingerprint()):
        run(["iptables-restore", "-w", "5", "--test", "--noflush"], text=text)
        try:
            run(["iptables-restore", "-w", "5", "--noflush"], text=text)
            ensure_hooks()
            run(["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"])
        except Exception:
            restore(before)
            if any(s["chains"] for s in before.values()):
                ensure_hooks()
            else:
                unhook()
                delete_chains()
            raise
    elif profiles:
        ensure_hooks()
        if Path('/proc/sys/net/ipv4/ip_forward').read_text().strip() != '1':
            run(["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"])
    if not profiles:
        unhook()
        delete_chains()
    for old in old_state["profiles"]:
        if old not in profiles:
            expire(old)
    atomic(owner, {"project": PROJECT, "schema": 1})
    atomic(STATE / "applied.json", {"profiles": profiles, "digest": digest, "fingerprint": fingerprint()})
    return profiles


def delete_chains():
    for table, names in CHAINS.items():
        for chain in names:
            if run(["iptables", "-w", "5", "-t", table, "-S", chain], check=False).returncode == 0:
                run(["iptables", "-w", "5", "-t", table, "-F", chain])
                run(["iptables", "-w", "5", "-t", table, "-X", chain])


def stop():
    if not (STATE / "owner.json").exists():
        return
    old = read_state()
    unhook()
    delete_chains()
    for p in old["profiles"]:
        expire(p)
    atomic(STATE / "applied.json", {"profiles": []})


def change(candidate):
    validate(candidate)
    old = load()
    if CONFIG.exists():
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        atomic(STATE / "backups" / (stamp + ".json"), old)
        for path in sorted((STATE / "backups").glob("*.json"))[:-10]:
            path.unlink()
    try:
        result = apply(candidate)
        atomic(CONFIG, candidate)
        return result
    except Exception as e:
        try:
            apply(old)
        except Exception as rollback:
            raise Error(f"Изменение не удалось: {e}; ошибка отката: {rollback}") from e
        raise


def parser():
    p = argparse.ArgumentParser(description="AWG-Relay — перенаправление UDP к зарубежному AmneziaWG")
    p.add_argument("--version", action="version", version=VERSION)
    sub = p.add_subparsers(dest="command", required=True)
    add = sub.add_parser("add", help="Добавить направление")
    add.add_argument("name")
    add.add_argument("--listen-port", required=True, type=int)
    add.add_argument("--listen-ip", default="0.0.0.0")
    add.add_argument("--target-host", required=True)
    add.add_argument("--target-port", required=True, type=int)
    add.add_argument("--interface", default="auto")
    add.add_argument("--public-host", default="")
    add.add_argument("--allow-from", action="append", default=[])
    add.add_argument("--allow-private", action="store_true")
    remove = sub.add_parser("remove", help="Удалить направление и только его NAT-сессии")
    remove.add_argument("name")
    for cmd in ["list", "status", "doctor", "apply", "refresh", "stop", "export"]:
        sub.add_parser(cmd)
    imp = sub.add_parser("import", help="Импорт JSON с проверкой и откатом при ошибке")
    imp.add_argument("file")
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    if args.command in ("list", "export"):
        cfg = load()
        if args.command == "export":
            print(json.dumps(cfg, ensure_ascii=False, indent=2))
        else:
            for p in cfg["profiles"]:
                entry = p["public_host"] or p["listen_ip"]
                print(f"{p['name']}: {entry}:{p['listen_port']}/UDP -> {p['target_host']}:{p['target_port']}/UDP")
            if not cfg["profiles"]:
                print("Направлений пока нет. Используйте awg-relay add --help")
        return 0
    if os.geteuid() != 0:
        raise Error("Нужны права root: sudo awg-relay ...")
    with locked():
        if args.command in ("status", "doctor"):
            cfg = load()
            environment(check_native=bool(cfg["profiles"]))
            status = read_state()
            expected = materialize(cfg, status["profiles"])
            healthy = expected == status["profiles"] and (not expected or status.get("fingerprint") == fingerprint())
            healthy = healthy and (not expected or Path('/proc/sys/net/ipv4/ip_forward').read_text().strip() == '1')
            healthy = healthy and (not expected or all(hook_exists(*h) for h in HOOKS))
            print(json.dumps({"version": VERSION, "rules_ready": healthy, "profiles": expected}, ensure_ascii=False, indent=2))
            if args.command == "doctor":
                for p in expected:
                    print(f"Маршрут к {p['target_ip']}: " + run(["ip", "-4", "route", "get", p["target_ip"]]).stdout.strip())
                print("Наличие правил не доказывает UDP-доступность и handshake AWG. Проверяйте с клиента, не с самого relay.")
            return 0 if healthy else 1
        if args.command == "stop":
            stop()
            print("Правила AWG-Relay сняты. Конфигурация сохранена; ip_forward не отключался.")
        elif args.command in ("apply", "refresh"):
            rows = apply(load())
            print(f"Правила применены: {len(rows)} направлений")
        else:
            cfg = load()
            if args.command == "add":
                if any(p["name"] == args.name for p in cfg["profiles"]):
                    raise Error("Имя уже существует; для замены используйте export/import")
                cfg["profiles"].append({"name": args.name, "listen_ip": args.listen_ip, "listen_port": args.listen_port,
                    "target_host": host(args.target_host), "target_port": args.target_port, "interface": args.interface,
                    "public_host": host(args.public_host) if args.public_host else "",
                    "allow_from": [str(ipaddress.IPv4Network(c, strict=False)) for c in args.allow_from] or ["0.0.0.0/0"],
                    "allow_private": args.allow_private})
            elif args.command == "remove":
                if not any(p["name"] == args.name for p in cfg["profiles"]):
                    raise Error("Направление не найдено")
                cfg["profiles"] = [p for p in cfg["profiles"] if p["name"] != args.name]
            elif args.command == "import":
                path = Path(args.file)
                if path.stat().st_size > 131072:
                    raise Error("Файл больше 128 КБ")
                cfg = validate(json.loads(path.read_text(encoding="utf-8")))
            rows = change(cfg)
            print(f"Сохранено: {len(rows)} направлений. Ключи AWG не изменяются.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Error, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print("Ошибка: " + str(error), file=sys.stderr)
        sys.exit(1)
