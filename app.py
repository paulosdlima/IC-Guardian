
from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import threading
import time
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, Query, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

try:
    from manuf import manuf as manuf_module
except ImportError:
    manuf_module = None

try:
    import psycopg
except ImportError:
    psycopg = None

APP_VERSION = "4.4.0"
SCAN_INTERVAL = int(os.getenv("SCAN_INTERVAL", "60"))
PING_TIMEOUT_MS = int(os.getenv("PING_TIMEOUT_MS", "500"))
CONCURRENCY = int(os.getenv("CONCURRENCY", "50"))
NETWORK_CIDR = os.getenv("NETWORK_CIDR", "").strip()
DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql://postgres:postgres@localhost:5432/guardian_db"
).strip()
HISTORY_RETENTION_DAYS = int(os.getenv("HISTORY_RETENTION_DAYS", "30"))
CLEANUP_INTERVAL_SECONDS = int(os.getenv("CLEANUP_INTERVAL_SECONDS", "86400"))
PACKET_LOSS_COUNT = int(os.getenv("PACKET_LOSS_COUNT", "4"))
SERVICE_SCAN_ENABLED = os.getenv("SERVICE_SCAN_ENABLED", "true").strip().lower() in ("1","true","yes","sim","on")
SERVICE_SCAN_TIMEOUT_MS = int(os.getenv("SERVICE_SCAN_TIMEOUT_MS", "250"))
SERVICE_SCAN_PORTS = os.getenv("SERVICE_SCAN_PORTS", "22,53,80,135,139,443,445,3389,8000,8001,8080,8443,9100").strip()
AUTO_DISCOVER_NETWORKS = os.getenv("AUTO_DISCOVER_NETWORKS", "true").strip().lower() in ("1","true","yes","sim","on")
AUTO_DISCOVER_INTERVAL_SECONDS = int(os.getenv("AUTO_DISCOVER_INTERVAL_SECONDS", "300"))
AUTO_DISCOVER_MAX_ADDRESSES = int(os.getenv("AUTO_DISCOVER_MAX_ADDRESSES", "1024"))
DISCOVERY_PING_COUNT = int(os.getenv("DISCOVERY_PING_COUNT", "1"))
LEARNED_NETWORKS_ENABLED = os.getenv("LEARNED_NETWORKS_ENABLED", "true").strip().lower() in ("1","true","yes","sim","on")
LEARNED_NETWORK_PREFIX = int(os.getenv("LEARNED_NETWORK_PREFIX", "24"))
LEARNED_NETWORK_PROBE_HOSTS = os.getenv("LEARNED_NETWORK_PROBE_HOSTS", "1,254").strip()
OUI_LOOKUP_ENABLED = os.getenv("OUI_LOOKUP_ENABLED", "true").strip().lower() in ("1","true","yes","sim","on")


app = FastAPI(
    title="IC Guardian - Monitoramento de Rede",
    version=APP_VERSION,
    description="Descoberta simples de computadores e equipamentos da rede local."
)

class DeviceIdentity(BaseModel):
    nome_exibicao: str | None = None
    tipo: str | None = None
    localizacao: str | None = None
    descricao: str | None = None


devices: dict[str, dict[str, Any]] = {}
scan_state = {
    "running": False,
    "last_scan": None,
    "last_duration": None,
    "network": None,
    "networks": [],
    "last_cleanup": None,
    "next_cleanup": None,
    "cleanup_deleted": 0,
    "cleanup_error": None,
    "auto_discovered_networks": 0,
    "auto_discovery_last_run": None,
    "auto_discovery_error": None,
    "error": None,
}


def run(command: list[str], timeout: float = 4) -> str:
    try:
        p = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            encoding="utf-8",
            errors="ignore",
        )
        return (p.stdout + "\n" + p.stderr).strip()
    except Exception:
        return ""


def local_ipv4() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    finally:
        s.close()


def resolve_network() -> ipaddress.IPv4Network:
    if NETWORK_CIDR:
        return ipaddress.ip_network(NETWORK_CIDR, strict=False)
    ip = local_ipv4()
    return ipaddress.ip_network(f"{ip}/24", strict=False)


def _is_safe_private_network(net: ipaddress.IPv4Network) -> bool:
    if not net.is_private:
        return False
    if net.is_loopback or net.is_multicast or net.is_link_local or net.is_reserved:
        return False
    if net.prefixlen > 30:
        return False
    if net.num_addresses > AUTO_DISCOVER_MAX_ADDRESSES:
        return False
    return True


def discover_windows_routes() -> list[dict[str, str]]:
    """Descobre sub-redes privadas a partir da tabela de rotas do Windows."""
    if platform.system().lower() != "windows":
        return []

    ps = (
        '$ErrorActionPreference = "SilentlyContinue"; '
        'Get-NetRoute -AddressFamily IPv4 | '
        'Where-Object { $_.DestinationPrefix -ne "0.0.0.0/0" -and '
        '$_.DestinationPrefix -notlike "127.*" -and '
        '$_.DestinationPrefix -notlike "169.254.*" -and '
        '$_.DestinationPrefix -notlike "224.*" } | '
        'Select-Object DestinationPrefix,InterfaceAlias,NextHop,RouteMetric | '
        'ConvertTo-Json -Compress'
    )

    raw = run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
        timeout=8,
    )
    if not raw:
        return []

    try:
        data = json.loads(raw)
    except Exception:
        return []

    if isinstance(data, dict):
        data = [data]

    found: dict[str, dict[str, str]] = {}
    for item in data:
        prefix = str(item.get("DestinationPrefix") or "").strip()
        if not prefix or "/" not in prefix:
            continue
        try:
            net = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            continue
        if not isinstance(net, ipaddress.IPv4Network):
            continue
        if not _is_safe_private_network(net):
            continue

        cidr = str(net)
        found[cidr] = {
            "cidr": cidr,
            "interface": str(item.get("InterfaceAlias") or "").strip(),
            "next_hop": str(item.get("NextHop") or "").strip(),
        }

    return list(found.values())


def _private_ipv4(ip_text: str) -> ipaddress.IPv4Address | None:
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return None
    if not isinstance(ip, ipaddress.IPv4Address):
        return None
    if not ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
        return None
    return ip


def discover_neighbor_candidates() -> list[dict[str, str]]:
    """
    Aprende possíveis sub-redes a partir de vizinhos/ARP que o Windows já conhece.
    Não faz brute force de 10/8, 172.16/12 ou 192.168/16.
    """
    if not LEARNED_NETWORKS_ENABLED:
        return []

    found: dict[str, dict[str, str]] = {}

    # ARP tradicional.
    txt = run(["arp", "-a"], timeout=4)
    for match in re.finditer(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", txt):
        ip = _private_ipv4(match.group(1))
        if not ip:
            continue
        try:
            net = ipaddress.ip_network(f"{ip}/{LEARNED_NETWORK_PREFIX}", strict=False)
        except ValueError:
            continue
        if _is_safe_private_network(net):
            found[str(net)] = {"cidr": str(net), "evidence": str(ip), "origin": "ARP"}

    # Cache de vizinhos do Windows.
    if platform.system().lower() == "windows":
        ps = (
            '$ErrorActionPreference = "SilentlyContinue"; '
            'Get-NetNeighbor -AddressFamily IPv4 | '
            'Where-Object { $_.State -ne "Unreachable" -and $_.IPAddress } | '
            'Select-Object IPAddress,InterfaceAlias,State | ConvertTo-Json -Compress'
        )
        raw = run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
            timeout=8,
        )
        if raw:
            try:
                data = json.loads(raw)
                if isinstance(data, dict):
                    data = [data]
                for item in data:
                    ip = _private_ipv4(str(item.get("IPAddress") or ""))
                    if not ip:
                        continue
                    try:
                        net = ipaddress.ip_network(f"{ip}/{LEARNED_NETWORK_PREFIX}", strict=False)
                    except ValueError:
                        continue
                    if _is_safe_private_network(net):
                        found[str(net)] = {
                            "cidr": str(net),
                            "evidence": str(ip),
                            "origin": "VIZINHO_WINDOWS",
                        }
            except Exception:
                pass

    return list(found.values())


def _probe_hosts_for_network(net: ipaddress.IPv4Network, evidence_ip: str | None = None) -> list[str]:
    candidates: list[str] = []
    if evidence_ip:
        ip = _private_ipv4(evidence_ip)
        if ip and ip in net:
            candidates.append(str(ip))

    for part in LEARNED_NETWORK_PROBE_HOSTS.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            host_num = int(part)
        except ValueError:
            continue
        if 0 < host_num < net.num_addresses - 1:
            candidates.append(str(net.network_address + host_num))

    # remove duplicados preservando ordem
    return list(dict.fromkeys(candidates))


def network_reachable(cidr: str, evidence_ip: str | None = None) -> bool:
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    if not isinstance(net, ipaddress.IPv4Network) or not _is_safe_private_network(net):
        return False

    for ip in _probe_hosts_for_network(net, evidence_ip):
        ok, _, _ = ping_discovery(ip)
        if ok:
            return True
    return False


def register_learned_networks() -> int:
    """
    Registra evidências de novas redes privadas.
    Uma rede aprendida só fica ativa/monitorada se responder a uma sonda.
    """
    if not LEARNED_NETWORKS_ENABLED or psycopg is None or not DATABASE_URL:
        return 0

    candidates = discover_neighbor_candidates()
    if not candidates:
        return 0

    changed = 0
    try:
        with psycopg.connect(DATABASE_URL, connect_timeout=5) as conn:
            with conn.cursor() as cur:
                for item in candidates:
                    cidr = item["cidr"]
                    evidence = item.get("evidence")
                    origin = item.get("origin") or "DESCOBERTA"
                    reachable = network_reachable(cidr, evidence)
                    nome = f"Detectada {cidr}"
                    descricao = (
                        f"Rede aprendida automaticamente por {origin}. "
                        f"Evidência: {evidence or 'não informada'}."
                    )

                    cur.execute(
                        """
                        INSERT INTO rede_redes (
                            nome, cidr, ativa, descricao,
                            descoberta_automatica, origem, ultima_deteccao,
                            criado_em, atualizado_em,
                            status_descoberta, evidencia_ip
                        )
                        VALUES (
                            %s, %s::cidr, %s, %s,
                            TRUE, 'DESCOBERTA', NOW(),
                            NOW(), NOW(),
                            %s, NULLIF(%s,'')::inet
                        )
                        ON CONFLICT (cidr) DO UPDATE SET
                            ultima_deteccao = NOW(),
                            atualizado_em = NOW(),
                            evidencia_ip = COALESCE(EXCLUDED.evidencia_ip, rede_redes.evidencia_ip),
                            status_descoberta = CASE
                                WHEN rede_redes.ativa = TRUE THEN 'MONITORANDO'
                                WHEN EXCLUDED.ativa = TRUE THEN 'MONITORANDO'
                                ELSE 'NOVA'
                            END,
                            ativa = CASE
                                WHEN rede_redes.ativa = TRUE THEN TRUE
                                ELSE EXCLUDED.ativa
                            END,
                            descoberta_automatica = CASE
                                WHEN rede_redes.descoberta_automatica = TRUE THEN TRUE
                                ELSE EXCLUDED.descoberta_automatica
                            END,
                            origem = COALESCE(NULLIF(rede_redes.origem,''), EXCLUDED.origem)
                        """,
                        (
                            nome,
                            cidr,
                            reachable,
                            descricao,
                            "MONITORANDO" if reachable else "NOVA",
                            evidence or "",
                        ),
                    )
                    changed += 1
            conn.commit()
        return changed
    except Exception as exc:
        scan_state["auto_discovery_error"] = str(exc)
        return 0


def register_discovered_networks() -> int:
    """Cadastra automaticamente novas redes privadas encontradas nas rotas do Windows."""
    if not AUTO_DISCOVER_NETWORKS or psycopg is None or not DATABASE_URL:
        return 0

    discovered = discover_windows_routes()
    now_iso = datetime.now(timezone.utc).isoformat()

    if not discovered:
        scan_state["auto_discovery_last_run"] = now_iso
        return 0

    inserted = 0
    try:
        with psycopg.connect(DATABASE_URL, connect_timeout=5) as conn:
            with conn.cursor() as cur:
                for item in discovered:
                    cidr = item["cidr"]
                    interface = item.get("interface") or "Windows"
                    nome = f"Auto {cidr}"
                    descricao = f"Detectada automaticamente via rota/interface {interface}."

                    cur.execute(
                        """
                        INSERT INTO rede_redes (
                            nome, cidr, ativa, descricao,
                            descoberta_automatica, origem, ultima_deteccao,
                            criado_em, atualizado_em
                        )
                        VALUES (
                            %s, %s::cidr, TRUE, %s,
                            TRUE, 'ROTA_WINDOWS', NOW(),
                            NOW(), NOW()
                        )
                        ON CONFLICT (cidr) DO UPDATE SET
                            ultima_deteccao = NOW(),
                            atualizado_em = NOW(),
                            descoberta_automatica = TRUE,
                            origem = CASE
                                WHEN rede_redes.origem IS NULL OR rede_redes.origem = ''
                                THEN 'ROTA_WINDOWS'
                                ELSE rede_redes.origem
                            END
                        RETURNING (xmax = 0) AS inserted
                        """,
                        (nome, cidr, descricao),
                    )
                    row = cur.fetchone()
                    if row and row[0]:
                        inserted += 1
            conn.commit()

        scan_state["auto_discovered_networks"] = inserted
        scan_state["auto_discovery_last_run"] = datetime.now(timezone.utc).isoformat()
        scan_state["auto_discovery_error"] = None
        return inserted
    except Exception as exc:
        scan_state["auto_discovery_error"] = str(exc)
        return 0


async def auto_discovery_loop() -> None:
    await asyncio.sleep(1)
    while True:
        await asyncio.to_thread(register_discovered_networks)
        await asyncio.to_thread(register_learned_networks)
        await asyncio.sleep(AUTO_DISCOVER_INTERVAL_SECONDS)


def load_active_networks() -> list[dict[str, Any]]:
    """Carrega redes ativas do PostgreSQL; usa a rede local como fallback."""
    rows: list[dict[str, Any]] = []
    if psycopg is not None and DATABASE_URL:
        try:
            with psycopg.connect(DATABASE_URL, connect_timeout=3) as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        SELECT id, nome, cidr::text
                        FROM rede_redes
                        WHERE ativa = TRUE
                        ORDER BY id
                    """)
                    for network_id, nome, cidr in cur.fetchall():
                        net = ipaddress.ip_network(cidr, strict=False)
                        rows.append({
                            "id": network_id,
                            "nome": nome,
                            "cidr": str(net),
                            "network": net,
                        })
        except Exception as exc:
            scan_state["error"] = f"Banco/rede_redes: {exc}"

    if not rows:
        net = resolve_network()
        rows.append({"id": None, "nome": "Rede Local", "cidr": str(net), "network": net})
    return rows


def persist_device(d: dict[str, Any]) -> None:
    """Insere/atualiza o equipamento e grava histórico."""
    if psycopg is None or not DATABASE_URL:
        return

    try:
        with psycopg.connect(DATABASE_URL, connect_timeout=3) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO rede_equipamentos (
                        ip, mac, hostname, nome_exibicao, tipo, fabricante, status,
                        latencia_ms, ttl, primeira_deteccao, ultima_deteccao,
                        ultima_mudanca_status, ativo, criado_em, atualizado_em,
                        rede_id, rede_cidr
                    )
                    VALUES (
                        %s::inet,
                        NULLIF(%s, '')::macaddr,
                        %s, %s, %s, %s, %s,
                        %s, %s,
                        %s::timestamptz,
                        %s::timestamptz,
                        %s::timestamptz,
                        TRUE, NOW(), NOW(),
                        %s, %s::cidr
                    )
                    ON CONFLICT (ip) DO UPDATE SET
                        mac = COALESCE(EXCLUDED.mac, rede_equipamentos.mac),
                        hostname = COALESCE(NULLIF(EXCLUDED.hostname,''), rede_equipamentos.hostname),
                        nome_exibicao = COALESCE(NULLIF(rede_equipamentos.nome_exibicao,''), EXCLUDED.nome_exibicao),
                        tipo = CASE
                            WHEN rede_equipamentos.tipo IS NULL
                              OR BTRIM(rede_equipamentos.tipo) = ''
                              OR UPPER(BTRIM(rede_equipamentos.tipo)) = 'DESCONHECIDO'
                              OR UPPER(rede_equipamentos.tipo) LIKE '%ESTIMADO%'
                            THEN EXCLUDED.tipo
                            ELSE rede_equipamentos.tipo
                        END,
                        fabricante = COALESCE(NULLIF(EXCLUDED.fabricante,''), rede_equipamentos.fabricante),
                        status = EXCLUDED.status,
                        latencia_ms = EXCLUDED.latencia_ms,
                        ttl = EXCLUDED.ttl,
                        ultima_deteccao = EXCLUDED.ultima_deteccao,
                        ultima_mudanca_status = CASE
                            WHEN rede_equipamentos.status IS DISTINCT FROM EXCLUDED.status
                            THEN EXCLUDED.ultima_deteccao
                            ELSE rede_equipamentos.ultima_mudanca_status
                        END,
                        ativo = TRUE,
                        atualizado_em = NOW(),
                        rede_id = EXCLUDED.rede_id,
                        rede_cidr = EXCLUDED.rede_cidr
                    RETURNING id
                    """,
                    (
                        d.get("ip"),
                        d.get("mac") or "",
                        d.get("hostname"),
                        d.get("nome"),
                        d.get("tipo") or "DESCONHECIDO",
                        d.get("fabricante"),
                        d.get("status") or "DESCONHECIDO",
                        d.get("latencia_ms"),
                        d.get("ttl"),
                        d.get("first_seen"),
                        d.get("last_seen"),
                        d.get("last_status_change"),
                        d.get("rede_id"),
                        d.get("rede_cidr"),
                    ),
                )
                equipamento_id = cur.fetchone()[0]

                cur.execute(
                    """
                    INSERT INTO rede_equipamentos_historico (
                        equipamento_id, ip, mac, hostname, status,
                        latencia_ms, ttl, coletado_em
                    )
                    VALUES (
                        %s, %s::inet, NULLIF(%s,'')::macaddr,
                        %s, %s, %s, %s, %s::timestamptz
                    )
                    """,
                    (
                        equipamento_id,
                        d.get("ip"),
                        d.get("mac") or "",
                        d.get("hostname"),
                        d.get("status") or "DESCONHECIDO",
                        d.get("latencia_ms"),
                        d.get("ttl"),
                        d.get("last_seen"),
                    ),
                )
            conn.commit()
    except Exception as exc:
        scan_state["error"] = f"Persistência PostgreSQL: {exc}"


def persist_offline_devices() -> None:
    """Atualiza equipamentos offline e grava a medição no histórico."""
    if psycopg is None or not DATABASE_URL:
        return

    try:
        with psycopg.connect(DATABASE_URL, connect_timeout=3) as conn:
            with conn.cursor() as cur:
                for d in devices.values():
                    if d.get("status") != "OFFLINE":
                        continue

                    cur.execute(
                        """
                        UPDATE rede_equipamentos
                           SET status='OFFLINE',
                               latencia_ms=NULL,
                               ultima_mudanca_status=%s::timestamptz,
                               atualizado_em=NOW(),
                               rede_id=%s,
                               rede_cidr=%s::cidr
                         WHERE ip=%s::inet
                        RETURNING id
                        """,
                        (
                            d.get("last_status_change"),
                            d.get("rede_id"),
                            d.get("rede_cidr"),
                            d.get("ip"),
                        ),
                    )
                    row = cur.fetchone()
                    if not row:
                        continue

                    cur.execute(
                        """
                        INSERT INTO rede_equipamentos_historico (
                            equipamento_id, ip, mac, hostname,
                            status, latencia_ms, ttl, coletado_em
                        )
                        VALUES (
                            %s, %s::inet, NULLIF(%s,'')::macaddr,
                            %s, 'OFFLINE', NULL, %s, NOW()
                        )
                        """,
                        (
                            row[0],
                            d.get("ip"),
                            d.get("mac") or "",
                            d.get("hostname"),
                            d.get("ttl"),
                        ),
                    )
            conn.commit()
    except Exception as exc:
        scan_state["error"] = f"Persistência offline PostgreSQL: {exc}"

def load_device_identities() -> dict[str, dict[str, str | None]]:
    """Carrega nome amigável e tipo já salvos no PostgreSQL."""
    result: dict[str, dict[str, str | None]] = {}
    if psycopg is None or not DATABASE_URL:
        return result
    try:
        with psycopg.connect(DATABASE_URL, connect_timeout=3) as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    SELECT host(ip), nome_exibicao, tipo, localizacao, descricao
                    FROM rede_equipamentos
                    WHERE ativo = TRUE
                """)
                for ip, nome_exibicao, tipo, localizacao, descricao in cur.fetchall():
                    result[str(ip)] = {
                        "nome_exibicao": nome_exibicao,
                        "tipo": tipo,
                        "localizacao": localizacao,
                        "descricao": descricao,
                    }
    except Exception:
        pass
    return result


def cleanup_history() -> None:
    """Mantém somente os últimos N dias do histórico."""
    if psycopg is None or not DATABASE_URL:
        return
    try:
        with psycopg.connect(DATABASE_URL, connect_timeout=5) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    DELETE FROM rede_equipamentos_historico
                    WHERE coletado_em < NOW() - (%s * INTERVAL '1 day')
                    """,
                    (HISTORY_RETENTION_DAYS,),
                )
                deleted = cur.rowcount
            conn.commit()

        now = datetime.now(timezone.utc)
        scan_state["last_cleanup"] = now.isoformat()
        scan_state["cleanup_deleted"] = deleted
        scan_state["cleanup_error"] = None
    except Exception as exc:
        scan_state["cleanup_error"] = str(exc)


async def cleanup_loop() -> None:
    # Primeira limpeza ocorre 24 horas após iniciar o Guardian.
    while True:
        now = datetime.now(timezone.utc)
        scan_state["next_cleanup"] = now.timestamp() + CLEANUP_INTERVAL_SECONDS
        await asyncio.sleep(CLEANUP_INTERVAL_SECONDS)
        await asyncio.to_thread(cleanup_history)


def parse_ping(text: str) -> tuple[bool, float | None, int | None]:
    low = text.lower()
    online = ("ttl=" in low or "ttl " in low) and (
        "tempo=" in low or "time=" in low or "tempo<" in low or "time<" in low
    )
    if not online:
        return False, None, None

    latency = None
    ttl = None
    m = re.search(r"(?:time|tempo)[=<]\s*([0-9.,]+)\s*ms", text, re.I)
    if m:
        try:
            latency = float(m.group(1).replace(",", "."))
        except ValueError:
            pass

    m = re.search(r"ttl[=\s:]+(\d+)", text, re.I)
    if m:
        try:
            ttl = int(m.group(1))
        except ValueError:
            pass

    return True, latency, ttl


def _parse_ping_samples(txt: str, expected_count: int) -> tuple[bool, float | None, int | None, float]:
    ttl_match = re.search(r"ttl[=\s:]+(\d+)", txt, re.I)
    ttl = int(ttl_match.group(1)) if ttl_match else None

    latencies: list[float] = []
    for m in re.finditer(r"(?:time|tempo)[=<]\s*([0-9.,]+)\s*ms", txt, re.I):
        try:
            latencies.append(float(m.group(1).replace(",", ".")))
        except ValueError:
            pass

    if not latencies and re.search(r"(?:time|tempo)<\s*1\s*ms", txt, re.I):
        latencies.append(1.0)

    received = len(latencies)
    if received == 0 and ttl is not None:
        received = 1

    expected_count = max(1, expected_count)
    loss_pct = round(max(0, expected_count - received) / expected_count * 100, 1)
    online = received > 0
    avg_latency = round(sum(latencies) / len(latencies), 2) if latencies else None
    return online, avg_latency, ttl, loss_pct


def ping_discovery(ip: str) -> tuple[bool, float | None, int | None]:
    count = max(1, DISCOVERY_PING_COUNT)
    if platform.system().lower() == "windows":
        txt = run(
            ["ping", "-n", str(count), "-w", str(PING_TIMEOUT_MS), ip],
            timeout=max(2, (PING_TIMEOUT_MS / 1000) * count + 2),
        )
    else:
        seconds = max(1, round(PING_TIMEOUT_MS / 1000))
        txt = run(
            ["ping", "-c", str(count), "-W", str(seconds), ip],
            timeout=max(2, seconds * count + 2),
        )
    online, latency, ttl, _ = _parse_ping_samples(txt, count)
    return online, latency, ttl


def ping_quality(ip: str) -> tuple[float | None, int | None, float]:
    count = max(1, PACKET_LOSS_COUNT)
    if platform.system().lower() == "windows":
        txt = run(
            ["ping", "-n", str(count), "-w", str(PING_TIMEOUT_MS), ip],
            timeout=max(3, (PING_TIMEOUT_MS / 1000) * count + 3),
        )
    else:
        seconds = max(1, round(PING_TIMEOUT_MS / 1000))
        txt = run(
            ["ping", "-c", str(count), "-W", str(seconds), ip],
            timeout=max(3, seconds * count + 3),
        )
    _, latency, ttl, loss_pct = _parse_ping_samples(txt, count)
    return latency, ttl, loss_pct

def hostname_for(ip: str) -> str | None:
    try:
        name = socket.gethostbyaddr(ip)[0].rstrip(".")
        if name and name != ip:
            return name
    except Exception:
        pass

    txt = run(["nslookup", ip], timeout=2)
    patterns = [
        r"Name:\s*([^\s]+)",
        r"Nome:\s*([^\s]+)",
        r"name\s*=\s*([^\s]+)",
    ]
    for p in patterns:
        m = re.search(p, txt, re.I)
        if m:
            name = m.group(1).rstrip(".")
            if name != ip:
                return name
    return None


def arp_table() -> dict[str, str]:
    result: dict[str, str] = {}
    txt = run(["arp", "-a"], timeout=3)
    for line in txt.splitlines():
        m = re.search(
            r"(\d{1,3}(?:\.\d{1,3}){3}).*?\b([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\b",
            line,
        )
        if m:
            result[m.group(1)] = m.group(2).replace("-", ":").upper()
    if platform.system().lower() != "windows":
        txt2 = run(["ip", "neigh"], timeout=3)
        for line in txt2.splitlines():
            m = re.search(
                r"(\d{1,3}(?:\.\d{1,3}){3}).*?lladdr\s+([0-9a-fA-F:]{17})",
                line,
            )
            if m:
                result[m.group(1)] = m.group(2).upper()
    return result


_OUI_PARSER = None
if manuf_module is not None:
    try:
        _OUI_PARSER = manuf_module.MacParser()
    except Exception:
        _OUI_PARSER = None


def manufacturer_for(mac: str | None) -> str | None:
    """Identifica fabricante localmente a partir do prefixo OUI do MAC."""
    if not OUI_LOOKUP_ENABLED or not mac:
        return None

    clean = re.sub(r"[^0-9A-Fa-f]", "", mac)
    if len(clean) != 12:
        return None

    # Endereços localmente administrados/aleatórios não possuem OUI confiável.
    try:
        first_octet = int(clean[:2], 16)
        if first_octet & 0x02:
            return "MAC PRIVADO / ALEATÓRIO"
    except ValueError:
        return None

    normalized = ":".join(clean[i:i+2] for i in range(0, 12, 2)).upper()

    if _OUI_PARSER is None:
        return "BASE OUI NÃO INSTALADA"

    try:
        vendor = None

        # Compatibilidade entre versões do pacote manuf.
        if hasattr(_OUI_PARSER, "get_manuf_long"):
            vendor = _OUI_PARSER.get_manuf_long(normalized)
        if not vendor and hasattr(_OUI_PARSER, "get_manuf"):
            vendor = _OUI_PARSER.get_manuf(normalized)

        vendor = str(vendor or "").strip()
        return vendor or "FABRICANTE NÃO IDENTIFICADO"
    except Exception:
        return "FABRICANTE NÃO IDENTIFICADO"


def device_type(hostname: str | None, ttl: int | None) -> str:
    n = (hostname or "").strip().lower()

    # Hostnames padrão do Windows normalmente começam com DESKTOP-.
    if n.startswith("desktop-") or n.startswith("laptop-"):
        return "COMPUTADOR / WINDOWS"

    if any(x in n for x in ["printer", "impressora", "epson", "brother", "laserjet"]):
        return "IMPRESSORA"
    if any(x in n for x in ["switch", "router", "gateway", "ap-", "accesspoint", "mikrotik", "ubiquiti"]):
        return "EQUIPAMENTO DE REDE"
    if any(x in n for x in ["server", "srv", "nas", "storage"]):
        return "SERVIDOR / STORAGE"

    # TTL é apenas indício, nunca identificação definitiva.
    if ttl is not None and ttl <= 64:
        return "LINUX / ANDROID / REDE (estimado)"
    if ttl is not None and ttl <= 128:
        return "WINDOWS / DISPOSITIVO (estimado)"
    return "DESCONHECIDO"


def _auto_type_can_be_replaced(value: str | None) -> bool:
    """Tipos genéricos/automáticos podem ser refinados por novas evidências."""
    v = (value or "").strip().upper()
    if not v:
        return True
    return (
        v == "DESCONHECIDO"
        or "ESTIMADO" in v
        or v in {
            "WINDOWS / DISPOSITIVO",
            "LINUX / ANDROID / REDE",
        }
    )


SERVICE_NAMES = {
    22: "SSH",
    53: "DNS",
    80: "HTTP",
    135: "RPC",
    139: "NetBIOS",
    443: "HTTPS",
    445: "SMB",
    3389: "RDP",
    8000: "HTTP-ALT",
    8001: "IC Guardian/API",
    8080: "HTTP-ALT",
    8443: "HTTPS-ALT",
    9100: "Impressora RAW",
}


def configured_service_ports() -> list[int]:
    ports: list[int] = []
    for part in SERVICE_SCAN_PORTS.split(","):
        try:
            p = int(part.strip())
        except ValueError:
            continue
        if 1 <= p <= 65535:
            ports.append(p)
    return list(dict.fromkeys(ports))


async def tcp_port_open(ip: str, port: int) -> bool:
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port),
            timeout=max(0.05, SERVICE_SCAN_TIMEOUT_MS / 1000),
        )
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def detect_services(ip: str) -> list[dict[str, Any]]:
    if not SERVICE_SCAN_ENABLED:
        return []
    ports = configured_service_ports()
    checks = await asyncio.gather(*(tcp_port_open(ip, p) for p in ports))
    return [
        {"porta": p, "protocolo": "TCP", "servico": SERVICE_NAMES.get(p, f"TCP/{p}")}
        for p, opened in zip(ports, checks)
        if opened
    ]


def infer_type_from_services(current_type: str | None, services: list[dict[str, Any]]) -> str | None:
    ports = {int(s["porta"]) for s in services}
    if 9100 in ports:
        return "IMPRESSORA"
    if 3389 in ports or 445 in ports or 135 in ports:
        return "COMPUTADOR / WINDOWS"
    if 22 in ports and (80 in ports or 443 in ports):
        return "REDE / SERVIDOR"
    if 53 in ports and (80 in ports or 443 in ports):
        return "ROTEADOR / DNS"
    return current_type


async def scan_network() -> None:
    if scan_state["running"]:
        return

    scan_state["running"] = True
    scan_state["error"] = None
    started = time.perf_counter()

    try:
        if AUTO_DISCOVER_NETWORKS:
            await asyncio.to_thread(register_discovered_networks)
        if LEARNED_NETWORKS_ENABLED:
            await asyncio.to_thread(register_learned_networks)
        networks = await asyncio.to_thread(load_active_networks)
        scan_state["networks"] = [
            {"id": n["id"], "nome": n["nome"], "cidr": n["cidr"]} for n in networks
        ]
        scan_state["network"] = ", ".join(n["cidr"] for n in networks)

        targets: list[tuple[str, dict[str, Any]]] = []
        for n in networks:
            hosts = [str(ip) for ip in n["network"].hosts()]
            if len(hosts) > 1022:
                raise RuntimeError(
                    f"A rede {n['cidr']} possui mais de 1.022 hosts. Use uma faixa menor."
                )
            targets.extend((ip, n) for ip in hosts)

        # Etapa 1: descoberta rápida.
        sem = asyncio.Semaphore(CONCURRENCY)

        async def discover(ip: str, network_info: dict[str, Any]):
            async with sem:
                ok, latency, ttl = await asyncio.to_thread(ping_discovery, ip)
                return ip, network_info, ok, latency, ttl

        discovery_results = await asyncio.gather(
            *(discover(ip, n) for ip, n in targets)
        )

        now = datetime.now(timezone.utc).isoformat()

        online_targets = [
            (ip, n, latency, ttl)
            for ip, n, ok, latency, ttl in discovery_results
            if ok
        ]

        arps = await asyncio.to_thread(arp_table)
        identities = await asyncio.to_thread(load_device_identities)
        online_keys: set[str] = set()

        # Hosts vistos via ARP também são evidência de presença na rede.
        # Isso permite exibir equipamentos que bloqueiam ICMP/ping (ex.: Windows com firewall).
        ping_online_ips = {ip for ip, _n, _lat, _ttl in online_targets}
        arp_targets: list[tuple[str, dict[str, Any]]] = []
        for ip in arps:
            if ip in ping_online_ips:
                continue
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            for n in networks:
                if addr in n["network"] and addr != n["network"].network_address and addr != n["network"].broadcast_address:
                    arp_targets.append((ip, n))
                    break

        # Etapa 2: qualidade somente nos hosts encontrados.
        quality_sem = asyncio.Semaphore(min(CONCURRENCY, 20))

        async def enrich(
            ip: str,
            n: dict[str, Any],
            discovery_latency: float | None,
            discovery_ttl: int | None,
        ):
            async with quality_sem:
                quality_latency, quality_ttl, packet_loss = await asyncio.to_thread(
                    ping_quality, ip
                )

            key = f"{n['cidr']}|{ip}"
            old = devices.get(key, {})
            name = old.get("hostname")
            if not name:
                name = await asyncio.to_thread(hostname_for, ip)

            mac = arps.get(ip) or old.get("mac")
            fabricante = manufacturer_for(mac) or old.get("fabricante")
            first_seen = old.get("first_seen") or now
            saved_identity = identities.get(ip, {})
            friendly_name = saved_identity.get("nome_exibicao") or name or ip
            latency = quality_latency if quality_latency is not None else discovery_latency
            ttl = quality_ttl if quality_ttl is not None else discovery_ttl
            inferred_type = device_type(name, ttl)
            stored_type = saved_identity.get("tipo")
            saved_type = inferred_type if _auto_type_can_be_replaced(stored_type) else stored_type

            d = {
                "ip": ip,
                "hostname": name,
                "nome": friendly_name,
                "mac": mac,
                "fabricante": fabricante,
                "status": "ONLINE",
                "latencia_ms": latency,
                "ttl": ttl,
                "perda_pct": packet_loss,
                "tipo": saved_type,
                "localizacao": saved_identity.get("localizacao"),
                "descricao": saved_identity.get("descricao"),
                "rede_id": n["id"],
                "rede_nome": n["nome"],
                "rede_cidr": n["cidr"],
                "first_seen": first_seen,
                "last_seen": now,
                "last_status_change": (
                    now if old.get("status") not in (None, "ONLINE")
                    else old.get("last_status_change") or first_seen
                ),
            }
            devices[key] = d
            online_keys.add(key)
            await asyncio.to_thread(persist_device, d)

        await asyncio.gather(
            *[
                enrich(ip, n, discovery_latency, discovery_ttl)
                for ip, n, discovery_latency, discovery_ttl in online_targets
            ]
        )

        # Etapa 3: equipamentos presentes no ARP, mas sem resposta ICMP.
        # Tentamos portas TCP conhecidas; mesmo sem porta aberta, ARP mantém o host como DETECTADO.
        arp_sem = asyncio.Semaphore(min(CONCURRENCY, 20))

        async def enrich_arp(ip: str, n: dict[str, Any]):
            async with arp_sem:
                services = await detect_services(ip)
                name = await asyncio.to_thread(hostname_for, ip)

            key = f"{n['cidr']}|{ip}"
            old = devices.get(key, {})
            name = name or old.get("hostname")
            saved_identity = identities.get(ip, {})
            mac = arps.get(ip) or old.get("mac")
            fabricante = manufacturer_for(mac) or old.get("fabricante")
            friendly_name = saved_identity.get("nome_exibicao") or name or ip
            inferred = infer_type_from_services(device_type(name, None), services)
            stored_type = saved_identity.get("tipo")
            saved_type = inferred if _auto_type_can_be_replaced(stored_type) else stored_type
            first_seen = old.get("first_seen") or now

            d = {
                "ip": ip,
                "hostname": name,
                "nome": friendly_name,
                "mac": mac,
                "fabricante": fabricante,
                "status": "DETECTADO",
                "latencia_ms": None,
                "ttl": old.get("ttl"),
                "perda_pct": None,
                "tipo": saved_type,
                "localizacao": saved_identity.get("localizacao"),
                "descricao": saved_identity.get("descricao"),
                "rede_id": n["id"],
                "rede_nome": n["nome"],
                "rede_cidr": n["cidr"],
                "first_seen": first_seen,
                "last_seen": now,
                "last_status_change": (
                    now if old.get("status") not in (None, "DETECTADO")
                    else old.get("last_status_change") or first_seen
                ),
                "servicos": services,
                "portas_abertas": [x["porta"] for x in services],
                "metodo_deteccao": "ARP" + (" + TCP" if services else ""),
            }
            devices[key] = d
            online_keys.add(key)  # presente: não deve ser convertido para OFFLINE abaixo
            await asyncio.to_thread(persist_device, d)

        await asyncio.gather(*(enrich_arp(ip, n) for ip, n in arp_targets))

        active_cidrs = {n["cidr"] for n in networks}
        for key, d in list(devices.items()):
            if d.get("rede_cidr") in active_cidrs and key not in online_keys:
                if d.get("status") != "OFFLINE":
                    d["last_status_change"] = now
                d["status"] = "OFFLINE"
                d["latencia_ms"] = None
                d["perda_pct"] = 100.0

        await asyncio.to_thread(persist_offline_devices)

        scan_state["last_scan"] = now
        scan_state["last_duration"] = round(time.perf_counter() - started, 2)

    except Exception as exc:
        scan_state["error"] = str(exc)
    finally:
        scan_state["running"] = False


async def background_loop():
    await asyncio.sleep(2)
    while True:
        await scan_network()
        await asyncio.sleep(SCAN_INTERVAL)


@app.on_event("startup")
async def startup_event():
    asyncio.create_task(background_loop())
    asyncio.create_task(cleanup_loop())
    asyncio.create_task(auto_discovery_loop())


@app.get("/api/status")
def api_status():
    all_devices = list(devices.values())
    online = sum(1 for d in all_devices if d.get("status") == "ONLINE")
    offline = sum(1 for d in all_devices if d.get("status") == "OFFLINE")
    detected = sum(1 for d in all_devices if d.get("status") == "DETECTADO")
    high_latency = sum(
        1 for d in all_devices
        if d.get("status") == "ONLINE"
        and d.get("latencia_ms") is not None
        and d["latencia_ms"] >= 100
    )
    avg = [
        d["latencia_ms"] for d in all_devices
        if d.get("status") == "ONLINE" and d.get("latencia_ms") is not None
    ]
    avg_latency = round(sum(avg) / len(avg), 2) if avg else 0

    return {
        "version": APP_VERSION,
        "network": scan_state["network"],
        "networks": scan_state["networks"],
        "redes_monitoradas": len(scan_state["networks"]),
        "history_retention_days": HISTORY_RETENTION_DAYS,
        "last_cleanup": scan_state["last_cleanup"],
        "next_cleanup": scan_state["next_cleanup"],
        "cleanup_deleted": scan_state["cleanup_deleted"],
        "cleanup_error": scan_state["cleanup_error"],
        "auto_discover_networks": AUTO_DISCOVER_NETWORKS,
        "auto_discovered_networks": scan_state["auto_discovered_networks"],
        "auto_discovery_last_run": scan_state["auto_discovery_last_run"],
        "auto_discovery_error": scan_state["auto_discovery_error"],
        "scan_running": scan_state["running"],
        "last_scan": scan_state["last_scan"],
        "last_duration_seconds": scan_state["last_duration"],
        "error": scan_state["error"],
        "total": len(all_devices),
        "online": online,
        "offline": offline,
        "detectado": detected,
        "latencia_alta": high_latency,
        "latencia_media": avg_latency,
    }



def _health_status(status: str, latency: float | None, loss: float | None) -> str:
    if status == "DETECTADO":
        return "ATENCAO"
    if status != "ONLINE":
        return "CRITICO"
    loss = float(loss or 0)
    latency = float(latency or 0)
    if loss >= 25 or latency >= 300:
        return "CRITICO"
    if loss >= 5 or latency >= 100:
        return "ATENCAO"
    return "NORMAL"


@app.patch("/api/device/{ip}/identity")
def api_update_device_identity(ip: str, payload: DeviceIdentity):
    nome = (payload.nome_exibicao or "").strip()
    tipo = (payload.tipo or "").strip()
    localizacao = (payload.localizacao or "").strip()
    descricao = (payload.descricao or "").strip()

    if psycopg is None or not DATABASE_URL:
        return {"ok": False, "error": "PostgreSQL indisponível."}

    try:
        with psycopg.connect(DATABASE_URL, connect_timeout=3) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE rede_equipamentos
                    SET nome_exibicao = NULLIF(%s, ''),
                        tipo = CASE
                            WHEN NULLIF(%s, '') IS NOT NULL THEN %s
                            ELSE tipo
                        END,
                        localizacao = NULLIF(%s, ''),
                        descricao = NULLIF(%s, ''),
                        atualizado_em = NOW()
                    WHERE ip = %s::inet
                    RETURNING id
                    """,
                    (nome, tipo, tipo, localizacao, descricao, ip),
                )
                row = cur.fetchone()
            conn.commit()

        if not row:
            return {"ok": False, "error": "Equipamento não encontrado no banco."}

        # Atualiza também a memória para refletir imediatamente na tela.
        for d in devices.values():
            if d.get("ip") == ip:
                if nome:
                    d["nome"] = nome
                if tipo:
                    d["tipo"] = tipo
                d["localizacao"] = localizacao or None
                d["descricao"] = descricao or None

        return {
            "ok": True,
            "ip": ip,
            "nome_exibicao": nome,
            "tipo": tipo,
            "localizacao": localizacao,
            "descricao": descricao,
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


@app.get("/api/networks")
def api_networks():
    if psycopg is None or not DATABASE_URL:
        return []
    try:
        with psycopg.connect(DATABASE_URL, connect_timeout=3) as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    SELECT
                        id, nome, cidr::text, ativa,
                        descoberta_automatica, origem,
                        ultima_deteccao, status_descoberta,
                        host(evidencia_ip)
                    FROM rede_redes
                    ORDER BY ativa DESC, id
                """)
                return [
                    {
                        "id": r[0], "nome": r[1], "cidr": r[2], "ativa": r[3],
                        "descoberta_automatica": r[4], "origem": r[5],
                        "ultima_deteccao": r[6], "status_descoberta": r[7] or ("MONITORANDO" if r[3] else "NOVA"),
                        "evidencia_ip": r[8],
                    }
                    for r in cur.fetchall()
                ]
    except Exception:
        return []


@app.get("/api/device/{ip}/services")
async def api_device_services(ip: str):
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        return {"ip": ip, "servicos": []}

    d = next((x for x in devices.values() if x.get("ip") == ip), {})
    services = d.get("servicos")
    if services is None and d.get("status") in ("ONLINE", "DETECTADO"):
        services = await detect_services(ip)
        d["servicos"] = services
        d["portas_abertas"] = [s["porta"] for s in services]
        d["tipo"] = infer_type_from_services(d.get("tipo"), services)
    return {"ip": ip, "servicos": services or []}


@app.get("/api/device/{ip}/history")
def api_device_history(
    ip: str,
    hours: int = Query(default=24, ge=1, le=168),
):
    if psycopg is None or not DATABASE_URL:
        return []

    try:
        with psycopg.connect(DATABASE_URL, connect_timeout=3) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT
                        coletado_em,
                        status,
                        latencia_ms::float8
                    FROM rede_equipamentos_historico
                    WHERE ip = %s::inet
                      AND coletado_em >= NOW() - (%s * INTERVAL '1 hour')
                    ORDER BY coletado_em
                    """,
                    (ip, hours),
                )
                return [
                    {
                        "coletado_em": r[0],
                        "status": r[1],
                        "latencia_ms": r[2],
                    }
                    for r in cur.fetchall()
                ]
    except Exception:
        return []


@app.get("/api/device/{ip}/summary")
def api_device_summary(ip: str):
    d = next((x for x in devices.values() if x.get("ip") == ip), None)
    if not d:
        return {}

    hist = api_device_history(ip, 24)
    vals = [x["latencia_ms"] for x in hist if x["latencia_ms"] is not None]
    return {
        **d,
        "saude": _health_status(d.get("status"), d.get("latencia_ms"), d.get("perda_pct")),
        "latencia_media_24h": round(sum(vals)/len(vals), 2) if vals else d.get("latencia_ms"),
        "latencia_maxima_24h": max(vals) if vals else d.get("latencia_ms"),
    }


@app.get("/api/worst")
def api_worst(limit: int = Query(default=5, ge=1, le=20)):
    rows = []
    for d in devices.values():
        score = (1000 if d.get("status") == "OFFLINE" else 250 if d.get("status") == "DETECTADO" else 0) + float(d.get("latencia_ms") or 0) + float(d.get("perda_pct") or 0) * 10
        rows.append({**d, "saude": _health_status(d.get("status"), d.get("latencia_ms"), d.get("perda_pct")), "_score": score})
    rows.sort(key=lambda x: x["_score"], reverse=True)
    for r in rows:
        r.pop("_score", None)
    return rows[:limit]


@app.get("/api/devices")
def api_devices(
    status: str | None = Query(default=None),
    search: str | None = Query(default=None),
    network: str | None = Query(default=None),
):
    rows = list(devices.values())
    if status:
        rows = [x for x in rows if x.get("status", "").upper() == status.upper()]
    if network:
        rows = [x for x in rows if str(x.get("rede_id")) == network or x.get("rede_cidr") == network]
    if search:
        q = search.lower()
        rows = [
            x for x in rows
            if q in str(x.get("ip", "")).lower()
            or q in str(x.get("hostname", "")).lower()
            or q in str(x.get("mac", "")).lower()
            or q in str(x.get("fabricante", "")).lower()
            or q in str(x.get("tipo", "")).lower()
            or q in str(x.get("rede_nome", "")).lower()
            or q in str(x.get("rede_cidr", "")).lower()
        ]
    for x in rows:
        x["saude"] = _health_status(x.get("status"), x.get("latencia_ms"), x.get("perda_pct"))
    rows.sort(key=lambda x: ({"ONLINE": 0, "DETECTADO": 1, "OFFLINE": 2}.get(x.get("status"), 3), x.get("nome") or x.get("ip")))
    return rows


@app.post("/api/scan")
async def api_scan():
    await scan_network()
    return api_status()


DASHBOARD = r"""<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>IC Guardian</title>
<style>
:root{
  --bg:#071018;--panel:#0e1b25;--panel2:#0a1620;--line:#1b3342;
  --text:#eef7fb;--muted:#8ca4b1;--green:#2ee58a;--red:#ff5b68;
  --yellow:#ffc34b;--blue:#42b8ff;--cyan:#47e3dc;
}
*{box-sizing:border-box}
body{margin:0;background:linear-gradient(180deg,#081520,#050b11);color:var(--text);font-family:Inter,Segoe UI,Arial,sans-serif}
header{height:72px;display:flex;align-items:center;justify-content:space-between;padding:0 24px;border-bottom:1px solid var(--line);background:#071018eF;position:sticky;top:0;z-index:10}
.brand{font-size:24px;font-weight:900}.brand b{color:var(--green)}.brand small{display:block;font-size:10px;color:var(--muted);text-transform:uppercase;letter-spacing:.15em;margin-top:3px}
main{max-width:1500px;margin:auto;padding:24px}
.hero{display:flex;align-items:center;justify-content:space-between;gap:20px;margin-bottom:18px}
.hero h1{margin:0;font-size:28px}.hero p{color:var(--muted);margin:6px 0 0}
button{border:0;border-radius:10px;background:var(--green);color:#032318;padding:10px 14px;font-weight:800;cursor:pointer}
button.secondary{background:#173343;color:#d9edf5}
.cards{display:grid;grid-template-columns:repeat(8,1fr);gap:12px;margin-bottom:16px}
.card,.panel{background:linear-gradient(145deg,var(--panel),var(--panel2));border:1px solid var(--line);border-radius:14px}
.card{padding:16px}.card label{display:block;color:var(--muted);font-size:10px;text-transform:uppercase;font-weight:800;letter-spacing:.08em}.card strong{display:block;font-size:28px;margin-top:9px}
.green{color:var(--green)}.red{color:var(--red)}.yellow{color:var(--yellow)}.blue{color:var(--blue)}.cyan{color:var(--cyan)}
.panel{padding:16px}.panel h2{margin:0 0 12px;font-size:16px}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}.toolbar input,.toolbar select{background:#07151e;color:var(--text);border:1px solid var(--line);border-radius:9px;padding:10px 11px}.toolbar input{min-width:300px}
.wrap{overflow:auto;max-height:670px;border:1px solid #132a38;border-radius:10px}
table{width:100%;border-collapse:collapse;font-size:12px}th{position:sticky;top:0;background:#0d1d28;text-align:left;color:#a6bdc8;padding:11px 9px;border-bottom:1px solid var(--line);font-size:9px;text-transform:uppercase;letter-spacing:.08em}td{padding:11px 9px;border-bottom:1px solid #132632}tbody tr:hover{background:#0e25311f}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:7px;background:#667983}.dot.on{background:var(--green);box-shadow:0 0 10px #2ee58a88}.dot.off{background:var(--red);box-shadow:0 0 10px #ff5b6888}.dot.detected{background:var(--yellow);box-shadow:0 0 10px #ffc34b88}
.badge{display:inline-block;border-radius:999px;padding:4px 7px;font-size:9px;font-weight:800;background:#16303e;color:#cfe6ef}.badge.warn{background:#493814;color:#ffd777}
.meta{color:var(--muted);font-size:11px;margin-top:10px;display:flex;justify-content:space-between;gap:15px;flex-wrap:wrap}

.health{display:inline-block;padding:4px 8px;border-radius:999px;font-size:9px;font-weight:800}
.health.normal{background:#123825;color:#67ef9c}
.health.atencao{background:#4a3815;color:#ffd36b}
.health.critico{background:#4b1c22;color:#ff7a85}
.row-click{cursor:pointer}
.detail-grid{display:grid;grid-template-columns:1.35fr .85fr;gap:12px;margin-top:16px}
.chart-wrap{height:280px;position:relative}
.detail-head{display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:12px}
.metrics-mini{display:grid;grid-template-columns:repeat(6,1fr);gap:8px;margin-top:12px}
.mini{border:1px solid var(--line);border-radius:10px;padding:10px;background:#0a1620}
.mini small{display:block;color:var(--muted);font-size:9px;text-transform:uppercase}
.mini strong{display:block;margin-top:4px;font-size:16px}
.rank-item{display:grid;grid-template-columns:28px 1fr 90px 70px 80px;gap:8px;align-items:center;padding:9px 0;border-bottom:1px solid #132632}
.alert-box{border:1px solid var(--line);border-radius:10px;padding:10px;margin-top:8px}
.edit-btn{background:#173343;color:#d9edf5;border:1px solid var(--line);padding:5px 8px;border-radius:7px;font-size:10px}
.modal-bg{display:none;position:fixed;inset:0;background:#0009;z-index:100;align-items:center;justify-content:center}
.modal-bg.show{display:flex}
.modal-card{width:min(520px,92vw);background:#0d1b25;border:1px solid var(--line);border-radius:14px;padding:18px;box-shadow:0 20px 80px #0008}
.modal-card h3{margin:0 0 12px}
.field{margin-top:12px}.field label{display:block;color:var(--muted);font-size:10px;text-transform:uppercase;margin-bottom:6px}
.field input,.field select,.field textarea{width:100%;background:#07151e;color:var(--text);border:1px solid var(--line);border-radius:9px;padding:10px 11px;font-family:inherit;resize:vertical}
.modal-actions{display:flex;justify-content:flex-end;gap:8px;margin-top:16px}
  .services-box{margin:10px 0 14px;padding:10px 12px;border:1px solid var(--line);border-radius:10px;background:#0a1620}
  .services-title{color:var(--muted);font-size:9px;text-transform:uppercase;font-weight:800;letter-spacing:.08em;margin-bottom:8px}
  .services-list{display:flex;gap:7px;flex-wrap:wrap}
  .service-badge{display:inline-block;border-radius:999px;padding:6px 9px;font-size:10px;font-weight:800;background:#16394a;color:#d8f3ff;border:1px solid #20506a}
  .service-empty{color:var(--muted);font-size:11px}


@media(max-width:1000px){.cards{grid-template-columns:repeat(3,1fr)}}@media(max-width:700px){.cards{grid-template-columns:repeat(2,1fr)}main{padding:12px}.hero{align-items:flex-start}.toolbar input{min-width:100%;width:100%}}
.footer{max-width:1500px;margin:4px auto 24px;padding:16px 24px;text-align:center;color:var(--muted);font-size:12px;border-top:1px solid var(--line)}
.footer strong{color:var(--text)}
</style>
</head>
<body>
<header>
  <div class="brand"><b>IC</b> Guardian<small>Monitoramento de Rede</small></div>
  <div style="display:flex;gap:12px;align-items:center">
    <span id="autoNetworkStatus" style="color:var(--muted);font-size:10px">Auto-redes...</span>
    <div id="clock" style="color:var(--muted);font-size:12px"></div>
  </div>
</header>
<main>
  <section class="hero">
    <div><h1>Computadores e equipamentos da rede</h1><p>Descoberta automática de equipamentos e monitoramento de latência e perda de pacotes.</p></div>
    <button onclick="scanNow()">↻ Escanear agora</button>
  </section>

  <section class="cards">
    <div class="card"><label>Redes monitoradas</label><strong id="kNetworks" class="cyan">0</strong></div>
    <div class="card"><label>Encontrados</label><strong id="kTotal" class="blue">0</strong></div>
    <div class="card"><label>Online</label><strong id="kOnline" class="green">0</strong></div>
    <div class="card"><label>Offline</label><strong id="kOffline" class="red">0</strong></div>
    <div class="card"><label>Detectados via ARP</label><strong id="kDetected" class="yellow">0</strong></div>
    <div class="card"><label>Latência alta</label><strong id="kHigh" class="yellow">0</strong></div>
    <div class="card"><label>Latência média</label><strong id="kAvg" class="cyan">0 ms</strong></div>
    <div class="card"><label>Próxima limpeza</label><strong id="kCleanup" class="yellow" style="font-size:18px">--</strong><div id="cleanupInfo" style="color:var(--muted);font-size:9px;margin-top:5px">Retenção: 30 dias</div></div>

  </section>

  <section class="panel">
    <h2>Equipamentos</h2>
    <div class="toolbar">
      <input id="search" placeholder="Pesquisar IP, nome, MAC, fabricante ou tipo..." oninput="loadDevices()">
      <select id="networkFilter" onchange="loadDevices()">
        <option value="">Todas as redes</option>
      </select>
      <select id="status" onchange="loadDevices()">
        <option value="">Todos</option>
        <option value="ONLINE">Online</option>
        <option value="DETECTADO">Detectado (ARP)</option>
        <option value="OFFLINE">Offline</option>
      </select>
    </div>
    <div class="wrap">
      <table>
        <thead><tr><th>Status</th><th>Saúde</th><th>Equipamento</th><th>IP</th><th>Rede</th><th>MAC</th><th>Fabricante</th><th>Tipo estimado</th><th>Latência</th><th>Perda</th><th>TTL</th><th>Última detecção</th><th>Ação</th></tr></thead>
        <tbody id="body"></tbody>
      </table>
    </div>
    <div class="meta"><span id="network">Rede: -</span><span id="updated">Aguardando primeira varredura...</span></div>
  </section>
<section class="detail-grid">
    <div class="panel">
      <div class="detail-head">
        <div>
          <h2>Detalhes do equipamento selecionado</h2>
          <div id="selectedSubtitle" style="color:var(--muted);font-size:11px">Clique em um equipamento da tabela.</div>
          <div id="selectedMeta" style="color:var(--muted);font-size:10px;margin-top:4px"></div>
        </div>
        <div>
          <button class="secondary" onclick="setRange(1)">1h</button>
          <button class="secondary" onclick="setRange(6)">6h</button>
          <button class="secondary" onclick="setRange(24)">24h</button>
          <button class="secondary" onclick="setRange(168)">7d</button>
        </div>
      </div>
      <div class="services-box">
        <div class="services-title">Serviços detectados</div>
        <div id="selectedServices" class="services-list"><span class="service-empty">Selecione um equipamento.</span></div>
      </div>
      <div class="chart-wrap"><canvas id="latChart"></canvas></div>
      <div class="metrics-mini">
        <div class="mini"><small>Latência atual</small><strong id="mCurrent">-</strong></div>
        <div class="mini"><small>Latência média 24h</small><strong id="mAvg">-</strong></div>
        <div class="mini"><small>Latência máxima 24h</small><strong id="mMax">-</strong></div>
        <div class="mini"><small>Perda atual</small><strong id="mLoss">-</strong></div>
        <div class="mini"><small>Saúde</small><strong id="mHealth">-</strong></div>
        <div class="mini"><small>Fabricante</small><strong id="mVendor" style="font-size:12px">-</strong></div>
      </div>
    </div>
    <div>
      <div class="panel">
        <h2>Equipamentos com pior desempenho</h2>
        <div id="worstList"></div>
      </div>
      <div class="panel" style="margin-top:12px">
        <h2>Resumo de alertas ativos</h2>
        <div id="alertSummary"></div>
      </div>
    </div>
  </section>

</main>

<footer class="footer">IC Guardian © 2026 • Desenvolvido por <strong>Paulo Lima</strong></footer>

<div id="identityModal" class="modal-bg" onclick="if(event.target===this)closeIdentity()">
  <div class="modal-card">
    <h3>Identificar equipamento</h3>
    <div id="identityIp" style="color:var(--muted);font-size:11px"></div>
    <div class="field">
      <label>Nome amigável</label>
      <input id="identityName" placeholder="Ex.: PC-Financeiro-01">
    </div>
    <div class="field">
      <label>Tipo do equipamento</label>
      <select id="identityType">
        <option value="">Manter atual</option>
        <option value="COMPUTADOR">Computador</option>
        <option value="NOTEBOOK">Notebook</option>
        <option value="SERVIDOR">Servidor</option>
        <option value="IMPRESSORA">Impressora</option>
        <option value="ACCESS POINT">Access Point</option>
        <option value="ROTEADOR">Roteador</option>
        <option value="SWITCH">Switch</option>
        <option value="CAMERA">Câmera</option>
        <option value="CELULAR / TABLET">Celular / Tablet</option>
        <option value="OUTRO">Outro</option>
      </select>
    </div>
    <div class="field">
      <label>Localização</label>
      <input id="identityLocation" placeholder="Ex.: Sala de TI">
    </div>
    <div class="field">
      <label>Descrição / Observação</label>
      <textarea id="identityDescription" rows="4" placeholder="Ex.: Servidor principal da rede"></textarea>
    </div>
    <div class="modal-actions">
      <button class="secondary" onclick="closeIdentity()">Cancelar</button>
      <button onclick="saveIdentity()">Salvar</button>
    </div>
  </div>
</div>

<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
<script>
let cleanupAt=null;
function cleanupCountdown(){
  const el=document.getElementById('kCleanup');
  if(!el){return;}
  if(!cleanupAt){el.textContent='--';return;}
  let sec=Math.max(0,Math.floor(cleanupAt-(Date.now()/1000)));
  const d=Math.floor(sec/86400); sec%=86400;
  const h=Math.floor(sec/3600); sec%=3600;
  const m=Math.floor(sec/60); const s=sec%60;
  el.textContent=(d?d+'d ':'')+String(h).padStart(2,'0')+'h '+String(m).padStart(2,'0')+'m '+String(s).padStart(2,'0')+'s';
}
setInterval(cleanupCountdown,1000);

const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt=v=>v?new Date(v).toLocaleString('pt-BR'):'-';


async function loadStatus(){
  const r=await fetch('/api/status',{cache:'no-store'}); const s=await r.json();
  document.getElementById('kNetworks').textContent=s.redes_monitoradas||0;
  const ans=document.getElementById('autoNetworkStatus');
  if(ans){
    if(!s.auto_discover_networks){
      ans.textContent='Auto-redes: desativado';
      ans.style.color='var(--muted)';
    }else if(s.auto_discovery_error){
      ans.textContent='Auto-redes: erro';
      ans.style.color='var(--red)';
    }else{
      ans.textContent='Auto-redes: ativo';
      ans.style.color='var(--green)';
    }
  }
  cleanupAt=s.next_cleanup||null;
  cleanupCountdown();
  const ci=document.getElementById('cleanupInfo');
  if(ci){
    const ultima=s.last_cleanup?new Date(s.last_cleanup).toLocaleString('pt-BR'):'ainda não executada';
    ci.textContent='Retenção: '+(s.history_retention_days||30)+' dias • Última: '+ultima+' • Removidos: '+(s.cleanup_deleted||0);
  }
  document.getElementById('kTotal').textContent=s.total||0;
  const nf=document.getElementById('networkFilter');
  const selected=nf.value;
  const opts=['<option value="">Todas as redes</option>'].concat(
    (s.networks||[]).map(n=>`<option value="${esc(n.id)}">${esc(n.nome)} — ${esc(n.cidr)}</option>`)
  );
  nf.innerHTML=opts.join('');
  if([...nf.options].some(o=>o.value===selected)) nf.value=selected;
  document.getElementById('kOnline').textContent=s.online||0;
  document.getElementById('kOffline').textContent=s.offline||0;
  document.getElementById('kDetected').textContent=s.detectado||0;
  document.getElementById('kHigh').textContent=s.latencia_alta||0;
  document.getElementById('kAvg').textContent=(s.latencia_media||0)+' ms';
  document.getElementById('network').textContent='Rede: '+(s.network||'-');
  document.getElementById('updated').textContent=s.scan_running?'Varredura em andamento...':('Última varredura: '+fmt(s.last_scan)+(s.last_duration_seconds!=null?' • '+s.last_duration_seconds+'s':''));
}
async function loadDevices(){
  const q=document.getElementById('search').value.trim();
  const st=document.getElementById('status').value;
  const net=document.getElementById('networkFilter').value;
  const params=new URLSearchParams(); if(q)params.set('search',q); if(st)params.set('status',st); if(net)params.set('network',net);
  const r=await fetch('/api/devices?'+params.toString(),{cache:'no-store'}); const data=await r.json();
  document.getElementById('body').innerHTML=data.map(d=>{
    const high=d.status==='ONLINE' && d.latencia_ms!=null && Number(d.latencia_ms)>=100;
    const hc=(d.saude||'NORMAL').toLowerCase();
    return `<tr class="row-click" onclick="selectDevice('${esc(d.ip)}')">
      <td><span class="dot ${d.status==='ONLINE'?'on':(d.status==='DETECTADO'?'detected':'off')}"></span>${esc(d.status)}</td>
      <td><span class="health ${hc}">${esc(d.saude||'NORMAL')}</span></td>
      <td><b>${esc(d.nome)}</b><div style="color:var(--muted);margin-top:3px">${esc(d.hostname||'')}</div></td>
      <td>${esc(d.ip)}</td>
      <td><b>${esc(d.rede_nome||"-")}</b><div style="color:var(--muted);margin-top:3px">${esc(d.rede_cidr||"")}</div></td>
      <td>${esc(d.mac||'-')}</td>
      <td><span class="badge">${esc(d.fabricante||'-')}</span></td>
      <td><span class="badge">${esc(d.tipo||'DESCONHECIDO')}</span></td>
      <td>${d.latencia_ms==null?'-':`<span class="${high?'yellow':''}">${esc(d.latencia_ms)} ms</span>`}</td>
      <td>${esc(d.perda_pct??0)}%</td>
      <td>${esc(d.ttl??'-')}</td>
      <td>${fmt(d.last_seen)}</td>
      <td><button class="edit-btn" onclick="event.stopPropagation();openIdentity('${esc(d.ip)}','${esc(d.nome)}','${esc(d.tipo||'')}','${esc(d.localizacao||'')}','${esc(d.descricao||'')}')">✎ Editar</button></td>
    </tr>`;
  }).join('') || '<tr><td colspan="13">Nenhum equipamento encontrado ainda.</td></tr>';
}

let selectedIp=null;
let selectedHours=24;
let latChart=null;

function setRange(h){
  selectedHours=h;
  if(selectedIp) loadSelected();
}

async function selectDevice(ip){
  selectedIp=ip;
  await loadSelected();
}

async function loadSelected(){
  if(!selectedIp)return;
  const [s,h,svc]=await Promise.all([
    fetch('/api/device/'+encodeURIComponent(selectedIp)+'/summary',{cache:'no-store'}).then(r=>r.json()),
    fetch('/api/device/'+encodeURIComponent(selectedIp)+'/history?hours='+selectedHours,{cache:'no-store'}).then(r=>r.json()),
    fetch('/api/device/'+encodeURIComponent(selectedIp)+'/services',{cache:'no-store'}).then(r=>r.json()).catch(()=>({servicos:[]}))
  ]);
  document.getElementById('selectedSubtitle').textContent=(s.nome||selectedIp)+' • '+selectedIp+' • '+(s.rede_nome||'');
  const meta=[];
  if(s.fabricante) meta.push('Fabricante: '+s.fabricante);
  if(s.localizacao) meta.push('Local: '+s.localizacao);
  if(s.descricao) meta.push(s.descricao);
  document.getElementById('selectedMeta').textContent=meta.join(' • ');
  document.getElementById('mCurrent').textContent=s.latencia_ms==null?'-':s.latencia_ms+' ms';
  document.getElementById('mAvg').textContent=s.latencia_media_24h==null?'-':s.latencia_media_24h+' ms';
  document.getElementById('mMax').textContent=s.latencia_maxima_24h==null?'-':s.latencia_maxima_24h+' ms';
  document.getElementById('mLoss').textContent=(s.perda_pct??0)+'%';
  document.getElementById('mHealth').textContent=s.saude||'-';
  document.getElementById('mVendor').textContent=s.fabricante||'-';

  const servicesEl=document.getElementById('selectedServices');
  const services=(svc&&Array.isArray(svc.servicos))?svc.servicos:[];
  servicesEl.innerHTML=services.length
    ? services.map(x=>`<span class="service-badge">${esc(x.porta)}/${esc(x.protocolo||'TCP')} • ${esc(x.servico||'Serviço')}</span>`).join('')
    : '<span class="service-empty">Nenhum serviço detectado nas portas monitoradas.</span>';

  const labels=h.map(x=>new Date(x.coletado_em).toLocaleTimeString('pt-BR',{hour:'2-digit',minute:'2-digit'}));
  const values=h.map(x=>x.latencia_ms);
  const ctx=document.getElementById('latChart');
  if(latChart)latChart.destroy();
  latChart=new Chart(ctx,{
    type:'line',
    data:{labels,datasets:[{label:'Latência (ms)',data:values,tension:.3,fill:true}]},
    options:{
      responsive:true,maintainAspectRatio:false,
      plugins:{legend:{labels:{color:'#cfe6ef'}}},
      scales:{
        x:{ticks:{color:'#8ca4b1'},grid:{color:'#17303d'}},
        y:{ticks:{color:'#8ca4b1'},grid:{color:'#17303d'}}
      }
    }
  });
}

async function loadWorst(){
  const a=await fetch('/api/worst?limit=5',{cache:'no-store'}).then(r=>r.json());
  document.getElementById('worstList').innerHTML=a.map((d,i)=>`
    <div class="rank-item" onclick="selectDevice('${esc(d.ip)}')" style="cursor:pointer">
      <b>${i+1}</b>
      <div><b>${esc(d.ip)}</b><div style="color:var(--muted);font-size:10px">${esc(d.nome||'')}</div></div>
      <div>${d.latencia_ms==null?'-':esc(d.latencia_ms)+' ms'}</div>
      <div>${esc(d.perda_pct??0)}%</div>
      <span class="health ${(d.saude||'NORMAL').toLowerCase()}">${esc(d.saude||'NORMAL')}</span>
    </div>`).join('');
  const alerts=a.filter(d=>d.saude!=='NORMAL');
  document.getElementById('alertSummary').innerHTML=alerts.map(d=>`
    <div class="alert-box">
      <b>${esc(d.ip)} — ${esc(d.nome||'')}</b>
      <div style="color:var(--muted);margin-top:4px">Status: ${esc(d.status)} • Latência: ${d.latencia_ms==null?'-':esc(d.latencia_ms)+' ms'} • Perda: ${esc(d.perda_pct??0)}%</div>
    </div>`).join('') || '<div style="color:var(--muted)">Nenhum alerta ativo.</div>';
}


let editingIp=null;
function openIdentity(ip,nome,tipo,localizacao,descricao){
  editingIp=ip;
  document.getElementById('identityIp').textContent='IP: '+ip;
  document.getElementById('identityName').value=nome||'';
  const sel=document.getElementById('identityType');
  sel.value=[...sel.options].some(o=>o.value===tipo)?tipo:'';
  document.getElementById('identityLocation').value=localizacao||'';
  document.getElementById('identityDescription').value=descricao||'';
  document.getElementById('identityModal').classList.add('show');
  setTimeout(()=>document.getElementById('identityName').focus(),50);
}
function closeIdentity(){
  document.getElementById('identityModal').classList.remove('show');
  editingIp=null;
}
async function saveIdentity(){
  if(!editingIp)return;
  const nome=document.getElementById('identityName').value.trim();
  const tipo=document.getElementById('identityType').value;
  const localizacao=document.getElementById('identityLocation').value.trim();
  const descricao=document.getElementById('identityDescription').value.trim();
  const r=await fetch('/api/device/'+encodeURIComponent(editingIp)+'/identity',{
    method:'PATCH',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({
      nome_exibicao:nome,
      tipo:tipo,
      localizacao:localizacao,
      descricao:descricao
    })
  });
  const data=await r.json();
  if(!data.ok){
    alert('Não foi possível salvar: '+(data.error||'erro desconhecido'));
    return;
  }
  const ip=editingIp;
  closeIdentity();
  await refresh();
  if(selectedIp===ip) await loadSelected();
}
document.addEventListener('keydown',e=>{
  if(e.key==='Escape')closeIdentity();
  if(e.key==='Enter' && document.getElementById('identityModal').classList.contains('show'))saveIdentity();
});

async function refresh(){try{await loadStatus();await loadDevices();await loadWorst();if(selectedIp)await loadSelected()}catch(e){}}
async function scanNow(){
  const btn=event.currentTarget; btn.disabled=true; btn.textContent='Escaneando...';
  try{await fetch('/api/scan',{method:'POST'});await refresh()}finally{btn.disabled=false;btn.textContent='↻ Escanear agora'}
}
setInterval(()=>document.getElementById('clock').textContent=new Date().toLocaleString('pt-BR'),1000);
setInterval(refresh,10000); refresh();
</script>
</body>
</html>"""


@app.get("/", response_class=HTMLResponse)
def dashboard():
    return HTMLResponse(DASHBOARD)
