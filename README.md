# Agente-de-Ciberseguran-a---Agente-auditor-de-firewall
Analisa regras de firewall, identifica permissões excessivas e sugere melhorias.

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Firewall Auditor — agente auditor de regras de firewall.

Baseado na skill `vulnerability-analysis` (skills/vulnerability-analysis/SKILL.md)
e no knowledge `security-basics` (agent/knowledge/security-basics.md).

O script lê uma configuração de firewall em JSON, aplica verificações
defensivas e monta um relatório que segue o processo da skill:

    1. Cenário     — o que está sendo auditado.
    2. Conceito    — o que é cada vulnerabilidade e qual princípio (CIA) afeta.
    3. Risco       — impacto × probabilidade, com severidade calculada.
    4. Investigação — como um profissional confirmaria o problema.
    5. Correção    — medidas defensivas, com o motivo de cada uma.
    6. Aprendizado — o que o estudante deve guardar.

Uso:
    python tools/firewall_auditor.py --demo
    python tools/firewall_auditor.py --config examples/firewall_rules.json
    python tools/firewall_auditor.py --config rules.json --format json --output report.json
    python tools/firewall_auditor.py --list-checks

Requisitos: Python 3.9+ e apenas a biblioteca padrão.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Iterable

TOOL_NAME = "firewall_auditor"
TOOL_VERSION = "1.1.0"

# Diretório base permitido para leitura/escrita (mitiga path traversal).
_BASE_DIR = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# Modelo de domínio
# ---------------------------------------------------------------------------

class Level(str, Enum):
    """Nível usado tanto para impacto quanto para probabilidade."""

    BAIXA = "baixa"
    MEDIA = "media"
    ALTA = "alta"
    CRITICA = "critica"


class Severity(str, Enum):
    """Severidade final, derivada da matriz de risco."""

    INFO = "info"
    BAIXA = "baixa"
    MEDIA = "media"
    ALTA = "alta"
    CRITICA = "critica"


class Principle(str, Enum):
    """Princípios de segurança (CIA) do knowledge security-basics."""

    CONFIDENCIALIDADE = "confidencialidade"
    INTEGRIDADE = "integridade"
    DISPONIBILIDADE = "disponibilidade"


_WEIGHT = {
    Level.BAIXA: 1,
    Level.MEDIA: 2,
    Level.ALTA: 3,
    Level.CRITICA: 4,
}

# Ordem crescente de gravidade (para ordenação/filtro).
_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.BAIXA: 1,
    Severity.MEDIA: 2,
    Severity.ALTA: 3,
    Severity.CRITICA: 4,
}

# Conjuntos de valores que representam "qualquer origem/destino".
_ANY_HOST_VALUES = {
    "any", "*", "0.0.0.0/0", "::/0",
    "0.0.0.0/0.0.0.0", "0.0.0.0", "::",
}

# Portas "qualquer".
_ANY_PORT_VALUES = {"any", "*", "", "all", "0-65535", "1-65535"}


def risk_score(impact: Level, probability: Level) -> int:
    """Score de risco = impacto × probabilidade (1..16)."""
    return _WEIGHT[impact] * _WEIGHT[probability]


def severity_from_score(score: int) -> Severity:
    """Converte score em severidade qualitativa."""
    if score >= 12:
        return Severity.CRITICA
    if score >= 8:
        return Severity.ALTA
    if score >= 4:
        return Severity.MEDIA
    if score >= 2:
        return Severity.BAIXA
    return Severity.INFO


# ---------------------------------------------------------------------------
# Serviços sensíveis — classificação em dimensões independentes
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ServiceInfo:
    name: str
    cleartext: bool = False       # tráfego sem criptografia
    remote_admin: bool = False    # painel/administração remota
    database: bool = False        # banco de dados


SENSITIVE_SERVICES: dict[int, ServiceInfo] = {
    21:   ServiceInfo("FTP", cleartext=True),
    22:   ServiceInfo("SSH", remote_admin=True),
    23:   ServiceInfo("Telnet", cleartext=True),
    25:   ServiceInfo("SMTP"),
    53:   ServiceInfo("DNS"),
    80:   ServiceInfo("HTTP", cleartext=True),
    111:  ServiceInfo("rpcbind"),
    135:  ServiceInfo("MS RPC", remote_admin=True),
    139:  ServiceInfo("NetBIOS"),
    161:  ServiceInfo("SNMP", cleartext=True),
    389:  ServiceInfo("LDAP", cleartext=True),
    445:  ServiceInfo("SMB", remote_admin=True),
    1433: ServiceInfo("MSSQL", database=True),
    1521: ServiceInfo("Oracle", database=True),
    2049: ServiceInfo("NFS"),
    3306: ServiceInfo("MySQL", database=True),
    3389: ServiceInfo("RDP", remote_admin=True),
    5432: ServiceInfo("PostgreSQL", database=True),
    5900: ServiceInfo("VNC", remote_admin=True),
    5985: ServiceInfo("WinRM", remote_admin=True),
    5986: ServiceInfo("WinRM/TLS", remote_admin=True),
    6379: ServiceInfo("Redis", database=True),
    27017: ServiceInfo("MongoDB", database=True),
}


# ---------------------------------------------------------------------------
# Portas — representação que preserva a semântica de listas/ranges
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PortSet:
    """
    Representa um conjunto de portas.

    - `is_any=True` → qualquer porta (ranges vazio).
    - `ranges` → tupla de intervalos (start, end) inclusivos.
    """

    is_any: bool
    ranges: tuple[tuple[int, int], ...] = ()

    def covers(self, port: int) -> bool:
        if self.is_any:
            return True
        return any(start <= port <= end for start, end in self.ranges)

    def span(self) -> int:
        """Quantidade total de portas cobertas (somatório dos intervalos)."""
        if self.is_any:
            return 65536
        return sum(end - start + 1 for start, end in self.ranges)


def parse_ports(raw: Any) -> PortSet:
    """
    Normaliza a representação de portas.

    Aceita:
      - "any", "*", "all", vazio → qualquer porta
      - "22"                      → porta única
      - "1000-2000"               → intervalo
      - "22,80,443"               → lista (preservada como intervalos)
      - "22,80,1000-2000"         → combinação

    Levanta ValueError para entrada inválida.
    """
    if raw is None:
        return PortSet(is_any=True)

    text = str(raw).strip().lower()
    if text in _ANY_PORT_VALUES:
        return PortSet(is_any=True)

    ranges: list[tuple[int, int]] = []
    for chunk in text.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start_s, end_s = chunk.split("-", 1)
            start, end = int(start_s), int(end_s)
        else:
            start = end = int(chunk)
        if start < 0 or end > 65535 or start > end:
            raise ValueError(f"Intervalo de portas inválido: {chunk!r}")
        ranges.append((start, end))

    if not ranges:
        return PortSet(is_any=True)

    # União de intervalos (para span correto e covers correto).
    ranges.sort()
    merged: list[tuple[int, int]] = [ranges[0]]
    for start, end in ranges[1:]:
        last_start, last_end = merged[-1]
        if start <= last_end + 1:
            merged[-1] = (last_start, max(last_end, end))
        else:
            merged.append((start, end))

    return PortSet(is_any=False, ranges=tuple(merged))


def is_any_host(value: Any) -> bool:
    if value is None:
        return True
    return str(value).strip().lower() in _ANY_HOST_VALUES


# ---------------------------------------------------------------------------
# Regra e achado
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FirewallRule:
    id: str
    action: str            # allow | deny
    protocol: str          # tcp | udp | icmp | any
    source: str
    destination: str = "any"
    port: str = "any"
    direction: str = "inbound"
    logging: bool = False
    description: str = ""

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "FirewallRule":
        if not isinstance(raw, dict):
            raise ValueError(f"Regra deve ser um objeto, recebido: {type(raw).__name__}")

        rule_id = str(raw.get("id") or "").strip()
        if not rule_id:
            raise ValueError("Regra sem 'id'")

        action = str(raw.get("action") or "").strip().lower()
        if action not in {"allow", "deny"}:
            raise ValueError(f"Regra {rule_id}: 'action' deve ser allow/deny, recebido {action!r}")

        protocol = str(raw.get("protocol") or "any").strip().lower()
        if protocol not in {"tcp", "udp", "icmp", "any"}:
            raise ValueError(f"Regra {rule_id}: 'protocol' inválido: {protocol!r}")

        return cls(
            id=rule_id,
            action=action,
            protocol=protocol,
            source=str(raw.get("source") or "any").strip(),
            destination=str(raw.get("destination") or "any").strip(),
            port=str(raw.get("port") if raw.get("port") is not None else "any").strip(),
            direction=str(raw.get("direction") or "inbound").strip().lower(),
            logging=bool(raw.get("logging", False)),
            description=str(raw.get("description") or "").strip(),
        )

    def ports(self) -> PortSet:
        return parse_ports(self.port)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    vulnerability: str
    concept: str
    principle: Principle
    impact: Level
    probability: Level
    severity_reason: str
    investigation: str
    recommendation: str
    learning: str

    @property
    def severity(self) -> Severity:
        return severity_from_score(risk_score(self.impact, self.probability))

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "vulnerability": self.vulnerability,
            "concept": self.concept,
            "principle": self.principle.value,
            "impact": self.impact.value,
            "probability": self.probability.value,
            "score": risk_score(self.impact, self.probability),
            "severity": self.severity.value,
            "severity_reason": self.severity_reason,
            "investigation": self.investigation,
            "recommendation": self.recommendation,
            "learning": self.learning,
        }


@dataclass
class AuditReport:
    scenario: str
    rule_count: int
    findings: list[Finding]
    default_policy: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def counts_by_severity(self) -> dict[str, int]:
        counts = {sev.value: 0 for sev in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "metadata": self.metadata,
            "scenario": self.scenario,
            "default_policy": self.default_policy,
            "rule_count": self.rule_count,
            "summary": {
                "total_findings": len(self.findings),
                "by_severity": self.counts_by_severity(),
            },
            "findings": [f.to_dict() for f in self.findings],
        }


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

def check_default_policy(config: dict[str, Any]) -> list[Finding]:
    policy = str(config.get("default_policy") or "allow").strip().lower()
    if policy == "deny":
        return []

    return [Finding(
        rule_id="DEFAULT-POLICY",
        title="Política padrão permissiva (default allow)",
        vulnerability="Configuração 'default allow' no firewall",
        concept=(
            "Quando a política padrão é 'allow', qualquer tráfego que não case com "
            "uma regra explícita de negação é aceito. Isso transforma cada porta "
            "esquecida em superfície de ataque."
        ),
        principle=Principle.CONFIDENCIALIDADE,
        impact=Level.CRITICA,
        probability=Level.ALTA,
        severity_reason=(
            "Impacto crítico: qualquer serviço exposto sem regra explícita fica "
            "acessível. Probabilidade alta: erros de configuração são comuns e "
            "não há barreira padrão para contê-los."
        ),
        investigation=(
            "Revisar a cláusula final da política e comparar com a baseline "
            "esperada: negar por padrão e liberar apenas o necessário "
            "(princípio do menor privilégio)."
        ),
        recommendation=(
            "Definir a política padrão como 'deny' e criar regras explícitas de "
            "allow somente para os fluxos necessários, documentando cada uma."
        ),
        learning=(
            "Firewall seguro nega por padrão. Tudo que é permitido deve ser "
            "explícito e justificado."
        ),
    )]


def _exposure_severity(info: ServiceInfo) -> tuple[Level, str]:
    """Define impacto e justificativa para exposição de serviço sensível."""
    if info.cleartext:
        return Level.CRITICA, "serviço em texto claro (credenciais interceptáveis)"
    if info.remote_admin:
        return Level.CRITICA, "administração remota exposta (brute force / RCE histórica)"
    if info.database:
        return Level.CRITICA, "banco de dados exposto (vazamento / acesso não autorizado)"
    return Level.ALTA, "serviço sensível exposto à internet"


def _check_exposed_services(rule: FirewallRule, ports: PortSet) -> list[Finding]:
    """Serviços sensíveis expostos quando a origem é 'qualquer'."""
    if not is_any_host(rule.source):
        return []
    if ports.is_any:
        # Coberto pelo check any-any.
        return []

    findings: list[Finding] = []
    for port, info in SENSITIVE_SERVICES.items():
        if not ports.covers(port):
            continue
        impact, reason = _exposure_severity(info)
        findings.append(Finding(
            rule_id=f"{rule.id}:port/{port}",
            title=f"Serviço sensível exposto à internet ({info.name}/{port})",
            vulnerability=f"Exposição de {info.name} na porta {port} para qualquer origem",
            concept=(
                f"A regra permite acesso à porta {port} ({info.name}) a partir de "
                "qualquer origem. Serviços sensíveis não deveriam estar acessíveis "
                "à internet sem controle adicional (VPN, allowlist, autenticação forte)."
            ),
            principle=Principle.CONFIDENCIALIDADE,
            impact=impact,
            probability=Level.ALTA,
            severity_reason=(
                f"Impacto {impact.value}: {reason}. Probabilidade alta: a porta "
                "está publicamente alcançável e é alvo constante de varredura."
            ),
            investigation=(
                f"Confirmar se a porta {port} está de fato escutando, se há "
                "autenticação forte, patches aplicados e se o acesso pode ser "
                "restringido por VPN ou allowlist."
            ),
            recommendation=(
                "Restringir a origem (VPN, jump host, allowlist de IPs), exigir "
                "autenticação forte e MFA quando aplicável, e manter o serviço "
                "atualizado. Nunca expor bancos de dados diretamente à internet."
            ),
            learning=(
                "Serviço sensível na internet = superfície de ataque. Restrinja "
                "origem antes de pensar em 'só uma portinha'."
            ),
        ))
    return findings


def _check_any_any(rule: FirewallRule, ports: PortSet) -> list[Finding]:
    if not is_any_host(rule.source):
        return []
    if not is_any_host(rule.destination):
        return []
    if not ports.is_any:
        return []

    return [Finding(
        rule_id=rule.id,
        title="Regra 'any-any' (origem, destino e porta irrestritos)",
        vulnerability="Regra permitindo qualquer origem → qualquer destino em qualquer porta",
        concept=(
            "Uma regra allow com origem, destino e porta irrestritos anula o "
            "propósito do firewall: todo o tráfego é aceito. É a forma mais "
            "grave de configuração permissiva."
        ),
        principle=Principle.CONFIDENCIALIDADE,
        impact=Level.CRITICA,
        probability=Level.ALTA,
        severity_reason=(
            "Impacto crítico: equivale a desligar a filtragem. Probabilidade "
            "alta: qualquer varredura encontra a superfície inteira exposta."
        ),
        investigation=(
            "Verificar se a regra é realmente necessária; na prática, quase "
            "nunca é. Comparar com as regras específicas que deveriam substituí-la."
        ),
        recommendation=(
            "Remover a regra any-any e criar regras específicas por origem, "
            "destino, protocolo e porta, com logging habilitado."
        ),
        learning=(
            "Firewall existe para restringir. Regra any-any é o oposto disso e "
            "deve ser tratada como incidente de configuração."
        ),
    )]


def _check_broad_range(rule: FirewallRule, ports: PortSet) -> list[Finding]:
    if ports.is_any:
        return []
    if ports.span() <= 1024:
        return []

    return [Finding(
        rule_id=rule.id,
        title="Faixa de portas ampla permitida",
        vulnerability=f"Regra permite {ports.span()} portas",
        concept=(
            "Permitir uma faixa ampla de portas (ex: 1000-65535) amplia a "
            "superfície de ataque sem necessidade. Serviços esquecidos ficam "
            "acessíveis sem intenção explícita."
        ),
        principle=Principle.CONFIDENCIALIDADE,
        impact=Level.MEDIA,
        probability=Level.MEDIA,
        severity_reason=(
            "Impacto médio: depende de quais serviços estejam escutando na "
            "faixa. Probabilidade média: serviços esquecidos são comuns."
        ),
        investigation=(
            "Listar quais portas realmente precisam estar abertas e comparar "
            "com a faixa permitida. Mapear serviços escutando no host."
        ),
        recommendation=(
            "Substituir a faixa por regras específicas por porta, revisando "
            "periodicamente quais serviços são necessários."
        ),
        learning=(
            "Abra só o que precisa. Faixa ampla é atalho que vira dívida de "
            "segurança."
        ),
    )]


def _check_cleartext(rule: FirewallRule, ports: PortSet) -> list[Finding]:
    """Protocolos em texto claro mesmo com origem restrita."""
    if ports.is_any:
        return []
    if is_any_host(rule.source):
        # Já coberto por _check_exposed_services.
        return []

    findings: list[Finding] = []
    for port, info in SENSITIVE_SERVICES.items():
        if not info.cleartext:
            continue
        if not ports.covers(port):
            continue
        findings.append(Finding(
            rule_id=f"{rule.id}:port/{port}",
            title=f"Protocolo em texto claro ({info.name}/{port})",
            vulnerability=f"Uso de {info.name} sem criptografia",
            concept=(
                f"{info.name} trafega dados sem criptografia. Credenciais e "
                "conteúdo podem ser interceptados por quem estiver no caminho "
                "(sniffing, MITM)."
            ),
            principle=Principle.CONFIDENCIALIDADE,
            impact=Level.ALTA,
            probability=Level.MEDIA,
            severity_reason=(
                "Impacto alto: interceptação expõe credenciais e dados. "
                "Probabilidade média: depende de posição na rede do atacante."
            ),
            investigation=(
                "Verificar se o serviço suporta versão criptografada "
                "(HTTPS, SSH, FTPS, SNMPv3) e se os clientes podem migrar."
            ),
            recommendation=(
                f"Substituir {info.name} por alternativa criptografada e "
                "desativar o serviço em texto claro."
            ),
            learning=(
                "Protocolo sem criptografia em rede é convite a interceptação. "
                "Prefira sempre a versão segura."
            ),
        ))
    return findings


def _check_no_logging(rule: FirewallRule) -> list[Finding]:
    if rule.logging:
        return []

    if rule.action == "deny":
        impact, probability = Level.MEDIA, Level.MEDIA
        title = "Regra de negação sem logging"
        vulnerability = "Negação sem registro de eventos"
        concept = (
            "Negar sem registrar impede detectar tentativas bloqueadas — você "
            "perde visibilidade sobre ataques em andamento."
        )
        investigation = (
            "Verificar se há logging centralizado (SIEM) e se a regra de deny "
            "está sendo registrada em algum ponto."
        )
        recommendation = (
            "Habilitar logging em regras de deny relevantes e enviar para "
            "SIEM/syslog com retenção adequada."
        )
        learning = (
            "Negar é bom; negar sem ver é cego. Logging é detecção."
        )
        severity_reason = (
            "Impacto médio: perda de visibilidade. Probabilidade média: "
            "tentativas de acesso ocorrem com frequência."
        )
        principle = Principle.DISPONIBILIDADE
    else:
        impact, probability = Level.MEDIA, Level.MEDIA
        title = "Regra de allow sem logging"
        vulnerability = "Permissão sem registro de eventos"
        concept = (
            "Permitir sem registrar impede auditar quem acessou o quê e "
            "dificulta investigação de incidentes."
        )
        investigation = (
            "Verificar se o fluxo permitido é registrado em firewall, host ou "
            "aplicação, e se há correlação centralizada."
        )
        recommendation = (
            "Habilitar logging na regra e garantir envio para SIEM/syslog."
        )
        learning = (
            "Sem log, não há evidência. Auditoria começa com registro."
        )
        severity_reason = (
            "Impacto médio: dificulta detecção e resposta. Probabilidade "
            "média: eventos relevantes ocorrem com frequência."
        )
        principle = Principle.DISPONIBILIDADE

    return [Finding(
        rule_id=rule.id,
        title=title,
        vulnerability=vulnerability,
        concept=concept,
        principle=principle,
        impact=impact,
        probability=probability,
        severity_reason=severity_reason,
        investigation=investigation,
        recommendation=recommendation,
        learning=learning,
    )]


def _check_icmp_any(rule: FirewallRule, ports: PortSet) -> list[Finding]:
    if rule.protocol != "icmp":
        return []
    if not is_any_host(rule.source):
        return []

    return [Finding(
        rule_id=rule.id,
        title="ICMP liberado para qualquer origem",
        vulnerability="Ping aberto para a internet",
        concept=(
            "ICMP liberado para qualquer origem permite descoberta do host e "
            "pode ser usado em amplificação/DDoS. Em muitos casos é apenas "
            "ruído, mas aumenta a exposição."
        ),
        principle=Principle.DISPONIBILIDADE,
        impact=Level.BAIXA,
        probability=Level.ALTA,
        severity_reason=(
            "Impacto baixo: raramente crítico sozinho. Probabilidade alta: "
            "varreduras de ICMP são constantes na internet."
        ),
        investigation=(
            "Verificar se o monitoramento depende de ICMP externo; caso "
            "contrário, restringir a origens conhecidas."
        ),
        recommendation=(
            "Restringir ICMP a origens confiáveis ou limitar tipos "
            "(ex: permitir apenas echo-reply, bloquear echo-request externo)."
        ),
        learning=(
            "ICMP não é 'só ping'. Avalie necessidade real antes de liberar."
        ),
    )]


def audit_rule(rule: FirewallRule) -> list[Finding]:
    """Aplica todos os checks a uma regra, sem duplicar achados."""
    try:
        ports = rule.ports()
    except ValueError as exc:
        return [_malformed_rule_finding(rule, str(exc))]

    if rule.action != "allow":
        # Regra de deny: só checamos logging.
        return _check_no_logging(rule)

    findings: list[Finding] = []
    any_any = _check_any_any(rule, ports)
    findings.extend(any_any)
    if not any_any:
        findings.extend(_check_exposed_services(rule, ports))
        findings.extend(_check_cleartext(rule, ports))
        findings.extend(_check_broad_range(rule, ports))
    findings.extend(_check_icmp_any(rule, ports))
    findings.extend(_check_no_logging(rule))
    return findings


def _malformed_rule_finding(rule: FirewallRule, reason: str) -> Finding:
    return Finding(
        rule_id=rule.id,
        title="Regra malformada — revisar",
        vulnerability=f"Configuração inválida: {reason}",
        concept=(
            "Regra com sintaxe inválida não é aplicada como esperado e pode "
            "causar comportamento imprevisível no firewall."
        ),
        principle=Principle.INTEGRIDADE,
        impact=Level.BAIXA,
        probability=Level.MEDIA,
        severity_reason=(
            "Impacto baixo isolado, mas regras malformadas indicam falta de "
            "processo de revisão — risco sistêmico."
        ),
        investigation="Revisar a regra, corrigir a sintaxe e reaplicar com validação.",
        recommendation=(
            "Adotar validação automatizada de configuração (lint de firewall) "
            "antes de aplicar em produção."
        ),
        learning=(
            "Configuração inválida é bug silencioso. Valide antes de aplicar."
        ),
    )


# ---------------------------------------------------------------------------
# Orquestração
# ---------------------------------------------------------------------------

def _config_sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def audit(config: dict[str, Any], config_bytes: bytes | None = None) -> AuditReport:
    if not isinstance(config, dict):
        raise ValueError("Configuração deve ser um objeto JSON no topo.")

    raw_rules = config.get("rules", [])
    if not isinstance(raw_rules, list):
        raise ValueError("'rules' deve ser uma lista.")

    rules: list[FirewallRule] = []
    findings: list[Finding] = list(check_default_policy(config))

    for raw in raw_rules:
        try:
            rule = FirewallRule.from_dict(raw)
        except ValueError as exc:
            # Cria um Finding informativo sem quebrar a auditoria.
            pseudo = FirewallRule(
                id=str(raw.get("id") if isinstance(raw, dict) else "<sem-id>"),
                action="allow",
                protocol="any",
                source="any",
            )
            findings.append(_malformed_rule_finding(pseudo, str(exc)))
            continue
        rules.append(rule)
        findings.extend(audit_rule(rule))

    # Ordena por severidade decrescente e, depois, por rule_id.
    findings.sort(key=lambda f: (-_SEVERITY_RANK[f.severity], f.rule_id))

    metadata = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "audited_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    if config_bytes is not None:
        metadata["config_sha256"] = _config_sha256(config_bytes)

    return AuditReport(
        scenario=str(config.get("scenario") or "Configuração sem cenário"),
        rule_count=len(rules),
        findings=findings,
        default_policy=str(config.get("default_policy") or "allow").strip().lower(),
        metadata=metadata,
    )


# ---------------------------------------------------------------------------
# Renderização
# ---------------------------------------------------------------------------

_SEVERITY_BADGE = {
    Severity.CRITICA: "[CRÍTICA]",
    Severity.ALTA:    "[ALTA]   ",
    Severity.MEDIA:   "[MÉDIA]  ",
    Severity.BAIXA:   "[BAIXA]  ",
    Severity.INFO:    "[INFO]   ",
}


def render_text(report: AuditReport, min_severity: Severity = Severity.INFO) -> str:
    min_rank = _SEVERITY_RANK[min_severity]
    filtered = [f for f in report.findings if _SEVERITY_RANK[f.severity] >= min_rank]

    lines: list[str] = []
    sep = "=" * 78
    lines.append(sep)
    lines.append("AUDITORIA DE FIREWALL")
    lines.append(f"Cenário: {report.scenario}")
    lines.append(f"Data:    {report.metadata.get('audited_at', '-')}")
    lines.append(f"Política padrão: {report.default_policy}")
    lines.append(f"Regras analisadas: {report.rule_count}")
    lines.append(f"Achados: {len(filtered)} (de {len(report.findings)} no total)")
    if "config_sha256" in report.metadata:
        lines.append(f"SHA-256 da config: {report.metadata['config_sha256']}")
    lines.append(sep)
    lines.append("")

    counts = report.counts_by_severity()
    lines.append("RESUMO POR SEVERIDADE")
    lines.append("-" * 78)
    for sev in (Severity.CRITICA, Severity.ALTA, Severity.MEDIA, Severity.BAIXA, Severity.INFO):
        lines.append(f"  {_SEVERITY_BADGE[sev]} {counts[sev.value]:>3}")
    lines.append("")

    if not filtered:
        lines.append("Nenhum achado dentro do filtro de severidade.")
        lines.append("")
        return "\n".join(lines)

    lines.append("ACHADOS")
    lines.append("-" * 78)
    for idx, f in enumerate(filtered, start=1):
        score = risk_score(f.impact, f.probability)
        lines.append("")
        lines.append(f"{idx}. {_SEVERITY_BADGE[f.severity]} {f.title}")
        lines.append(f"   Regra: {f.rule_id}")
        lines.append(f"   Vulnerabilidade: {f.vulnerability}")
        lines.append(f"   Conceito: {f.concept}")
        lines.append(f"   Princípio afetado: {f.principle.value}")
        lines.append(f"   Impacto: {f.impact.value} | Probabilidade: {f.probability.value} | Score: {score}")
        lines.append(f"   Justificativa: {f.severity_reason}")
        lines.append(f"   Investigação: {f.investigation}")
        lines.append(f"   Correção: {f.recommendation}")
        lines.append(f"   Aprendizado: {f.learning}")

    lines.append("")
    lines.append(sep)
    lines.append("Fim do relatório.")
    lines.append(sep)
    return "\n".join(lines)


def render_json(report: AuditReport, min_severity: Severity = Severity.INFO) -> str:
    min_rank = _SEVERITY_RANK[min_severity]
    payload = report.to_dict()
    payload["findings"] = [
        f for f in payload["findings"]
        if _SEVERITY_RANK[Severity(f["severity"])] >= min_rank
    ]
    payload["summary"]["filtered_findings"] = len(payload["findings"])
    return json.dumps(payload, ensure_ascii=False, indent=2)


# ---------------------------------------------------------------------------
# Demo
# ---------------------------------------------------------------------------

def build_demo_config() -> dict[str, Any]:
    return {
        "scenario": "Servidor web de laboratório — configuração didática",
        "default_policy": "allow",
        "rules": [
            {
                "id": "R1-any-any",
                "action": "allow",
                "protocol": "any",
                "source": "0.0.0.0/0",
                "destination": "any",
                "port": "any",
                "direction": "inbound",
                "logging": False,
                "description": "Regra ampla demais (exemplo ruim).",
            },
            {
                "id": "R2-ssh-aberto",
                "action": "allow",
                "protocol": "tcp",
                "source": "0.0.0.0/0",
                "destination": "10.0.0.10",
                "port": "22",
                "direction": "inbound",
                "logging": True,
                "description": "SSH exposto para a internet (exemplo ruim).",
            },
            {
                "id": "R3-telnet",
                "action":
