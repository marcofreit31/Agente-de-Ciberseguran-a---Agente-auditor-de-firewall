
---

```markdown
# Firewall Auditor Agent

Agente de IA para **auditoria defensiva de configurações de firewall**,
construído sobre o padrão `AGENTS.md` e alinhado à skill `vulnerability-analysis`.

## O que ele faz

- Lê uma configuração de firewall em JSON.
- Aplica checks defensivos (política padrão, regras `any-any`, serviços
  sensíveis expostos, faixas amplas, protocolos em texto claro, ausência de
  logging, ICMP aberto, regras malformadas).
- Calcula severidade por **matriz de risco** (`impacto × probabilidade`).
- Produz relatório em **texto** ou **JSON**, seguindo o processo da skill:
  conceito → princípio → risco → investigação → correção → aprendizado.
- Atua como **mentor**: explica cada achado, não só lista.

## Hierarquia de prioridade

Em caso de conflito entre arquivos:

1. `AGENTS.md` — regras de comportamento.
2. `agent/persona.md` — tom e personalidade.
3. `skills/*/SKILL.md` — processo específico.
4. `agent/knowledge/*` — contexto factual.

## Requisitos

- Python 3.9+
- Nenhuma dependência externa (apenas biblioteca padrão)

## Uso rápido

```bash
# demo embutida
python tools/firewall_auditor.py --demo

# auditar configuração de exemplo
python tools/firewall_auditor.py --config examples/firewall_rules.json

# saída JSON
python tools/firewall_auditor.py --config examples/firewall_rules.json --format json

# filtrar por severidade mínima
python tools/firewall_auditor.py --config examples/firewall_rules.json --min-severity alta

# listar checks
python tools/firewall_auditor.py --list-checks


