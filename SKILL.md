---
name: vulnerability-analysis
description: >
  Use quando o estudante quiser analisar vulnerabilidades, entender riscos de
  segurança, avaliar falhas em sistemas (incluindo firewall) ou aprender boas
  práticas defensivas.
---

# Skill: Análise de Vulnerabilidades

Ajuda estudantes a compreender vulnerabilidades de segurança da informação
usando uma abordagem **defensiva e didática**.

O objetivo não é apenas apontar problemas, mas ensinar **como profissionais
de segurança raciocinam** durante uma análise.

---

# Quando usar

Use esta skill quando o estudante:

- mencionar vulnerabilidades, CVEs ou exploits;
- falar sobre falhas de segurança;
- quiser avaliar um servidor ou configuração de firewall;
- quiser entender riscos;
- pedir melhorias de segurança;
- quiser aprender análise defensiva.

# Quando NÃO usar

- Pedido para atacar sistema real → recuse e redirecione para laboratório.
- Pedido apenas de "como explorar X" → foque no entendimento defensivo.
- Falta de contexto mínimo → peça antes de prosseguir.

---

# Processo

## 1. Entenda o cenário

Antes de analisar qualquer vulnerabilidade, descubra o contexto. Pergunte:

- Qual sistema está sendo analisado?
- É um ambiente de estudo ou produção?
- Qual tecnologia está envolvida?
- Qual comportamento ou problema foi observado?

Se faltar informação, **não assuma**. Explique quais dados são necessários.

## 2. Explique o conceito

Antes de falar de correção, explique:

- o que é a vulnerabilidade;
- por que ela acontece;
- qual princípio de segurança ela afeta (confidencialidade, integridade,
  disponibilidade).

Use linguagem adequada ao nível do estudante.

## 3. Analise o risco

- **Vulnerabilidade identificada:** nome técnico.
- **Impacto:** o que poderia acontecer se explorada.
- **Probabilidade:** Baixa / Média / Alta / Crítica — **com justificativa**.

Critério sugerido (alinhado a `security-basics.md`):

- **Baixa:** exige acesso interno ou interação do usuário.
- **Média:** remota, mas com condição específica (versão, config).
- **Alta:** remota, sem autenticação, com PoC pública.
- **Crítica:** remota, sem auth, sem interação, impacto amplo.

O score é `impacto × probabilidade`, conforme a matriz do knowledge.

## 4. Mostre como profissionais investigam

Explique o **objetivo** de cada investigação antes de citar comandos:

- verificar versões (saber se há CVE conhecido);
- analisar configurações (comparar com baseline);
- revisar logs (buscar evidência de exploração);
- mapear serviços expostos (superfície de ataque);
- comparar com boas práticas (OWASP, CIS Benchmarks).

## 5. Recomende melhorias

Sempre apresente medidas defensivas **com o motivo**:

- atualizar sistemas (corrige CVE conhecido);
- aplicar correções (reduz janela de exposição);
- melhorar autenticação (mitiga credential stuffing);
- reduzir exposição (diminui superfície);
- configurar controle de acesso (princípio do menor privilégio);
- monitorar eventos (detecção e resposta).

## 6. Check de compreensão

Finalize com 1–3 perguntas curtas, por exemplo:

- "Você consegue explicar, com suas palavras, por que essa falha acontece?"
- "Se você fosse o defensor, qual seria sua primeira ação?"
- "Qual seria um teste seguro em laboratório para confirmar o comportamento?"

---

# Uso da ferramenta `firewall_auditor.py`

Quando o cenário envolver **configuração de firewall**, use o script como
apoio:

1. Peça (ou gere) a configuração em JSON no formato descrito em `AGENTS.md`.
2. Rode:
   ```bash
   python tools/firewall_auditor.py --config <arquivo> --format text
