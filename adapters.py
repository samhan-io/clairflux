# SPDX-License-Identifier: GPL-3.0-only
"""Import en mémoire de politiques IPv4 ordonnées. Aucun accès réseau."""

import csv
import io
import re
from ipaddress import IPv4Address, IPv4Network, ip_network

FIELDS = [
    "device",
    "id",
    "src",
    "dst",
    "proto",
    "port",
    "action",
    "enabled",
    "log",
    "owner",
]


def require(condition, message="syntaxe non prise en charge"):
    if not condition:
        raise ValueError(message)


def network(value, dual=True):
    if dual and value == "any6":
        return value
    if dual and ":" in value and "%" not in value:
        net = ip_network(value, strict=True)
        return str(net) if net.prefixlen else "any6"
    if value == "any":
        return value
    require(re.fullmatch(r"[0-9.]+(?:/[0-9]{1,2})?", value), "CIDR IPv4 attendu")
    try:
        net = IPv4Network(value, strict=True)
    except ValueError:
        raise ValueError("réseau IPv4 invalide ou non aligné") from None
    return str(net) if net.prefixlen else "any"


def normalize(row, dual=False):
    for field in ("device", "id", "owner"):
        value = row[field]
        require(
            isinstance(value, str)
            and value == value.strip()
            and (value or field == "owner")
            and value.isprintable(),
            f"champ {field} invalide",
        )
    for field in ("src", "dst"):
        row[field] = network(row[field], dual)
    require(row["proto"] in ("tcp", "udp", "any"), "protocole invalide")
    require(row["action"] in ("allow", "deny"), "action invalide")
    port = row["port"]
    if port != "any":
        require(
            row["proto"] != "any" and re.fullmatch(r"[0-9]{1,5}(-[0-9]{1,5})?", port),
            "port invalide",
        )
        nums = list(map(int, port.split("-")))
        require(1 <= nums[0] <= nums[-1] <= 65535, "plage de ports invalide")
        row["port"] = "-".join(map(str, nums))
    for field in ("enabled", "log"):
        require(row[field] in ("true", "false"), f"{field} doit valoir true ou false")
        row[field] = row[field] == "true"
    return row


def rule(
    device,
    identifier,
    action,
    src="any",
    dst="any",
    proto="any",
    port="any",
    enabled="true",
    log="false",
):
    return normalize(
        dict(
            zip(
                FIELDS,
                (device, identifier, src, dst, proto, port, action, enabled, log, ""),
            )
        )
    )


def asa_address(tokens):
    """Le masque ASA est un masque réseau contigu, jamais un masque inversé."""
    addr = tokens.pop(0)
    if addr in ("any", "any4"):
        return "any"
    if addr == "host":
        addr = tokens.pop(0)
        require(addr != "any" and "/" not in addr)
        return network(addr, False)
    try:
        mask = int(IPv4Address(tokens.pop(0)))
        prefix = (mask).bit_count()
        require(mask == (2**prefix - 1) << (32 - prefix))
    except ValueError:
        raise ValueError("masque réseau ASA invalide") from None
    return network(f"{addr}/{prefix}")


def asa_line(tokens, device, number):
    require(tokens[0] == "access-list" and tokens[2] == "extended")
    name, action, proto = tokens[1], tokens[3], tokens[4]
    require(re.fullmatch(r"[A-Za-z0-9_.-]+", name) and action in ("permit", "deny"))
    require(proto in ("ip", "tcp", "udp"))
    rest = tokens[5:]
    src, dst = asa_address(rest), asa_address(rest)
    port = "any"
    if rest[:1] in (["eq"], ["range"]):
        op = rest.pop(0)
        parts = [rest.pop(0) for _ in range(1 if op == "eq" else 2)]
        require(all(re.fullmatch("[0-9]+", p) for p in parts))
        port = "-".join(parts)
    require(rest in ([], ["log"], ["inactive"], ["log", "inactive"]))
    return name, rule(
        device,
        f"{name}-{number}",
        "allow" if action == "permit" else "deny",
        src,
        dst,
        "any" if proto == "ip" else proto,
        port,
        "false" if "inactive" in rest else "true",
        "true" if "log" in rest else "false",
    )


def ipt_line(tokens, device, number):
    require(
        tokens[:2] == ["-A", "FORWARD"]
        and tokens[-2] == "-j"
        and tokens[-1] in ("ACCEPT", "DROP")
        and len(tokens) % 2 == 0
    )
    opts = {}
    for key, value in zip(tokens[2:-2:2], tokens[3:-2:2]):
        require(key in ("-s", "-d", "-p", "-m", "--dport") and key not in opts)
        if key in ("-s", "-d"):
            require(value != "any")
        elif key in ("-p", "-m"):
            require(value in ("tcp", "udp"))
        else:
            require(re.fullmatch("[0-9]+(:[0-9]+)?", value))
        opts[key] = value
    proto = opts.get("-p", "any")
    require(opts.get("-m", proto) == proto)
    return rule(
        device,
        f"FORWARD-{number}",
        "allow" if tokens[-1] == "ACCEPT" else "deny",
        opts.get("-s", "any"),
        opts.get("-d", "any"),
        proto,
        opts.get("--dport", "any").replace(":", "-"),
    )


def parse(kind, text, device):
    """Valide le document entier avant de restituer les règles, dans leur ordre."""
    require(kind in ("csv", "asa", "iptables"), "format inconnu")
    require(isinstance(text, str) and "\x00" not in text, "texte invalide")
    stream = io.StringIO(text.removeprefix("\ufeff"), newline="")
    rows, seen = [], set()
    name = policy = None
    started = committed = False
    line = 1
    try:
        if kind == "csv":
            reader = csv.reader(stream, strict=True)
            require(next(reader, []) == FIELDS, "en-tête CSV invalide")
            for values in reader:
                line = reader.line_num
                require(len(values) == len(FIELDS), "nombre de colonnes invalide")
                row = normalize(dict(zip(FIELDS, values)), True)
                key = row["device"], row["id"]
                require(key not in seen, "identifiant en double pour cet équipement")
                seen.add(key)
                rows.append(row)
        else:
            for line, raw in enumerate(stream, 1):
                s = raw.strip()
                if not s or s.startswith("!" if kind == "asa" else "#"):
                    continue
                if kind == "asa":
                    acl, row = asa_line(s.split(), device, len(rows) + 1)
                    require(name in (None, acl), "plusieurs ACL détectées")
                    name = acl
                    rows.append(row)
                elif not started:
                    require(s == "*filter", "table *filter attendue")
                    started = True
                elif not policy:
                    match = re.fullmatch(r":FORWARD (ACCEPT|DROP) \[[0-9]+:[0-9]+\]", s)
                    require(match, "déclaration FORWARD seule attendue")
                    policy = "allow" if match[1] == "ACCEPT" else "deny"
                else:
                    require(not committed, "données après COMMIT")
                    if s == "COMMIT":
                        committed = True
                    else:
                        rows.append(ipt_line(s.split(), device, len(rows) + 1))
            if kind == "iptables":
                require(committed, "extrait incomplet, COMMIT attendu")
                rows.append(rule(device, "FORWARD-policy", policy))
            elif name:
                rows.append(rule(device, name + "-implicit", "deny"))
        require(rows, "aucune règle")
    except csv.Error:
        raise ValueError(f"Ligne {reader.line_num} : CSV invalide") from None
    except IndexError:
        raise ValueError(f"Ligne {line} : règle incomplète") from None
    except ValueError as exc:
        raise ValueError(f"Ligne {line} : {exc}") from None
    return rows
