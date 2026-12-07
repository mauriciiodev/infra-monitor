# Jornada Infra Monitor

## Etapa 01
Escopo inicial e requisito permanente de Mini Monitor tipo post-it.

## Etapa 02 — MVP 0.1
Implementados servidor Node.js, probes ICMP/TCP/HTTP, histórico JSON limitado, dashboard web, modo demo, token local, cliente Electron expansível, configuração de opacidade e topo, persistência de posição, inicialização opcional, impressão e testes CI.
Decisão: MVP em JavaScript e armazenamento JSON, sem Next.js/PostgreSQL/Redis, para reduzir dependências iniciais.
Pendências: SNMP, bandeja, notificações nativas, acesso remoto seguro, cadastro visual, autenticação multiusuário, testes GUI, empacotamento e validação Docker. Testes CI ainda não confirmados.

## Etapa 03 — v0.2 preview
Teste manual anterior confirmado pelo usuário: demo, expansão, autenticação e dois dispositivos reais online. Nenhum endereço real ou token registrado. Implementados servidor embutido, porta dinâmica, token de sessão automático, migração de configuração local, cadastro/remoção visual, janela sem moldura, bandeja, notificações e workflow NSIS. Build e execução da nova versão ainda não confirmados. Pendentes auditoria de dependências, descoberta autorizada, edição direta, gráficos, RTT real e validação de segurança/GUI.
