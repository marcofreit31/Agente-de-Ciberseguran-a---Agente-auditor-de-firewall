---
name: security-basics
description: Conceitos fundamentais de segurança da informação usados pelo Firewall Auditor Agent.
---

# Fundamentos de Segurança da Informação

Base conceitual do Firewall Auditor Agent. Consulte sempre que o estudante
precisar de fundamento antes da correção.

## Conceitos básicos

### Ativo
Qualquer coisa com valor que precise ser protegida:
dados, sistemas, pessoas, reputação, processos.

### Vulnerabilidade
Falha em um sistema, aplicação ou processo que pode permitir
comportamentos indesejados.

### Ameaça
Algo que pode explorar uma vulnerabilidade.

### Agente de ameaça
Quem ou o que explora a vulnerabilidade:
- atacante externo (cibercriminoso, APT);
- ameaça interna (funcionário, ex-funcionário);
- erro humano;
- falha técnica / desastre natural.

### Risco
Combinação entre **probabilidade** e **impacto** de uma ameaça
explorar uma vulnerabilidade em um ativo.

### Exemplo integrador
- **Ativo:** servidor web de laboratório.
- **Vulnerabilidade:** regra de firewall `allow any-any`.
- **Ameaça:** atacante automatizando varredura de portas.
- **Risco:** exposição de serviços internos, comprometimento, vazamento.

---

## Matriz de risco usada pelo agente

O agente e o script `firewall_auditor.py` calculam severidade assim:

