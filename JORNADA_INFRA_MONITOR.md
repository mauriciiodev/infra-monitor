# Jornada Infra Monitor

## Etapa 01
Escopo inicial e requisito permanente de Mini Monitor tipo post-it.

## Etapa 02 — MVP 0.1
Implementados servidor Node.js, probes ICMP/TCP/HTTP, histórico JSON limitado, dashboard web, modo demo, token local, cliente Electron expansível, configuração de opacidade e topo, persistência de posição, inicialização opcional, impressão e testes CI.
Decisão: MVP em JavaScript e armazenamento JSON, sem Next.js/PostgreSQL/Redis, para reduzir dependências iniciais.
Pendências: SNMP, bandeja, notificações nativas, acesso remoto seguro, cadastro visual, autenticação multiusuário, testes GUI, empacotamento e validação Docker. Testes CI ainda não confirmados.

## Etapa 03 — v0.2 preview
Teste manual anterior confirmado pelo usuário: demo, expansão, autenticação e dois dispositivos reais online. Nenhum endereço real ou token registrado. Implementados servidor embutido, porta dinâmica, token de sessão automático, migração de configuração local, cadastro/remoção visual, janela sem moldura, bandeja, notificações e workflow NSIS. Build e execução da nova versão ainda não confirmados. Pendentes auditoria de dependências, descoberta autorizada, edição direta, gráficos, RTT real e validação de segurança/GUI.

## Etapa 04 — v0.2.1
Dependências diretas atualizadas e fixadas: Electron 45.6.1 e electron-builder 26.18.0. Ícone de bandeja gerado por bitmap. Instalador x64 com nome padronizado e auditoria npm preservada como artefato separado. Build, auditoria e execução no Windows ainda não confirmados.

## Etapa 05 — v0.3 preview
Cliente web local somente leitura com token de sessão separado; HTTPS remoto opcional mediante certificado e configuração administrativa. Descoberta ICMP autorizada por faixa privada local, /24–/30, oito verificações concorrentes, seleção visual de resultados e testes de limites. Nenhum endereço real registrado. Pendente validação do build, GUI, configuração remota visual e correção RTT.

## Etapa 06 — v0.3.1
Build e testes automatizados da v0.3.0 aprovados (workflow 47906354264). Adicionada resolução DNS reversa com timeout e fallback para IP. Nomes não são identificação verificada. Build da v0.3.1 e teste em rede real pendentes; HTTPS remoto ainda exige configuração administrativa.

## Etapa 07 — v0.3.2
Usuário confirmou funcionamento da descoberta. Removidas notificações nativas e IPC correspondente; adicionadas edição visual de nome/grupo e sugestões por DNS com MAC local quando disponível. Testes adicionados; build e GUI pendentes. Nenhum dado real da rede registrado.

## Etapa 08 — v0.3.3
Correção de identificação retroativa com DNS reverso e ARP local, preservando nomes personalizados. RTT extraído da resposta ICMP e monitoramento limitado a oito processos concorrentes. Fabricante por OUI ainda pendente; testes e instalador desta revisão não confirmados.

## Correção v0.3.3
RTT ICMP extraído da resposta do ping; concorrência limitada a oito; identificação de cadastrados com preservação de nomes personalizados. Conflito de edição reconciliado. Popups continuam desativados. Build e teste Windows pendentes.

### Correção do build 0.3.3
Workflow 47913262908 falhou em npm test por declaração duplicada de identifyTargets. Função consolidada no commit 865254dd91c08897c2d3b291ad81382f21dc0648. Nova validação pendente.

## Etapa 09 — v0.3.4: identificação por sinais de rede
Identificação combina DNS reverso com sondagens TCP limitadas de serviços típicos: RTSP/serviços de câmera, SMB/RDP/WinRM de Windows, serviços de gerenciamento de roteadores/APs e impressão. Categorias são estimativas, com evidências e confiança; portas web genéricas não bastam para adivinhar o tipo. A identificação roda automaticamente na abertura e após importar dispositivos, preservando nomes e grupos personalizados. Testes unitários adicionados para assinaturas e falsos positivos. OUI/MAC não é usado como tipo de dispositivo, pois fabricante não determina função. Build, testes e validação real pendentes.

## Etapas 10–13 — v0.3.5 a v0.5.0
Identificação por fabricante offline, gateway da tabela de rotas, seleção de blocos locais, interface em abas, filtros, títulos web e classificação manual. Descoberta local opcional por ONVIF, mDNS, SSDP e NetBIOS com escopo autorizado e limites de consultas. Build Windows e testes hospedados Windows/Linux da v0.5.0 aprovados nos workflows 47943830266 e 47943830143. Validação manual da descoberta ampliada e assinatura do instalador continuam pendentes. Documentação consolidada em português, demonstração apenas sintética e pipeline de pré-lançamento restrito à versão 0.5.0, sem declarar implantação ou estabilidade em produção.
