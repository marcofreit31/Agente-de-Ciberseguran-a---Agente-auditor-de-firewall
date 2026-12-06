
---

## 📄 `README.md` (raiz do projeto)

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

## Estrutura
