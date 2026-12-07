# Infra Monitor

[![Checks](https://github.com/mauriciiodev/infra-monitor/actions/workflows/checks.yml/badge.svg)](https://github.com/mauriciiodev/infra-monitor/actions/workflows/checks.yml)

Monitoramento local de infraestrutura para equipamentos autorizados. A versão 0.5.0 é a entrega de portfólio; veja as limitações e o instalador abaixo.

## Quick start (Node.js 22)
```sh
npm start
```
Open http://127.0.0.1:8787. Demo mode uses synthetic data.

## Windows Mini Monitor
With the server running, open another terminal:
```sh
npm install
npm run desktop
```
Use Details to expand the window; the Monitor menu controls always-on-top, opacity and optional startup. The server must be started separately. Build an experimental installer with npm run build:windows (not yet verified).

## Real mode (PowerShell)
Copy config.example.json to config.local.json and edit only for authorized devices. Set INFRA_TOKEN to a unique secret of at least 24 characters, set INFRA_DEMO to 0, then run npm start. Enter the token in the dashboard. Never commit local configuration or tokens. The server binds to loopback only; remote access is not supported yet.

## Implemented
ICMP reachability (ping command duration, not true RTT), TCP connect and plain HTTP root checks, device groups, rolling JSON history, status-change messages, browser print-to-PDF, desktop compact/expanded window, demo mode, token-protected real API.

## Limitations
Preview only. No SNMP, TLS probes, remote deployment, multi-user authentication, tray or native notifications yet. Local JSON replaces the planned PostgreSQL/Redis stack for this MVP. Dockerfile is experimental; loopback binding limits container access. No verified installer or GUI test yet. Browser print dialog is not a dedicated PDF engine. ICMP failure does not prove a host is down.

## Português
Execute npm start para abrir o servidor local em modo demonstração. Em outro terminal, execute npm install e npm run desktop para abrir o Mini Monitor. Consulte as limitações acima antes de usar em produção.

## Version 0.2 preview — standalone Windows app
Download the installer artifact from the [Windows installer workflow](https://github.com/mauriciiodev/infra-monitor/actions/workflows/installer.yml) after a successful build. Extract the artifact ZIP and run the EXE. It is unsigned and not yet validated on a desktop. Close the old app/server first. The desktop starts its own loopback server on a random port and creates a per-session token automatically. It imports the old configuration from ~/infra-monitor/config.local.json if present, without overwriting an existing desktop configuration. Otherwise it opens in demo mode. Expand Details to add or remove authorized targets. Data is stored in Electron's userData directory. No Node.js installation is needed for the packaged app. Closing hides the app; use tray Exit or the expanded Encerrar button to stop monitoring. The old standalone server remains optional. No remote access or network discovery yet. Native notifications, tray, migration and installation require GUI validation. Dependency audit is informational and not a security certification.

## v0.3 preview: browser and discovery
In Details, choose Abrir cliente Web for a local read-only browser session. The session link is confidential and expires when the app exits. Optional LAN HTTPS viewer requires administrator-provisioned trusted certificate/key and INFRA_TLS_CERT, INFRA_TLS_KEY, INFRA_WEB_BIND environment settings; remote setup is not yet graphical. Never expose the service to the internet. Discovery is desktop-only, explicitly authorized, private directly attached IPv4 ranges /24–/30, 8 concurrent ICMP probes, up to 254 addresses per scan. Select responding addresses to import (100 total targets). No response does not prove a device is offline; discovery does not identify OS or computer type. Ping measurements still include process overhead. Build and GUI validation pending.

## v0.3.2 — Silent monitor and device labels
Native popups removed. Discovery shows reverse DNS, Windows ARP MAC when available, and tentative category based on hostname. Edit names and groups from Details. MAC does not establish device type; no camera access or external vendor lookup. Existing configurations preserved.

## RTT correction
ICMP latency uses reply RTT instead of process duration. Existing targets can be enriched via Identificar equipamentos cadastrados; custom names are preserved. DNS and MAC may be unavailable; older history is unchanged.

## v0.3.5 preview — Gateway e fabricante offline
A identificação consulta a configuração IPv4 do Windows e a base de fabricantes MAC incluída no aplicativo. MACs locais/multicast ou compartilhados entre vários IPs não são utilizados como evidência de fabricante. Um fabricante conhecido pode sugerir câmera ou equipamento de rede com confiança baixa, nunca confirmar modelo ou tipo físico. Nenhum MAC é enviado a serviços externos. A identificação continua restrita aos alvos locais autorizados; dispositivos sem evidência suficiente continuam não identificados. A consulta MAC pode usar a cache ARP, que não confirma presença atual. Validação na rede real e no Windows continua necessária.

## v0.3.6 preview — Sub-rede real e blocos locais
A lista de redes informa a interface, IP e CIDR reais. Interfaces possivelmente virtuais são sinalizadas pelo nome (heurística). Redes locais /20 a /24 são divididas em blocos /24 selecionáveis; cada busca exige confirmação e verifica no máximo 256 endereços. Em uma rede /20, endereços terminados em .0 ou .255 podem ser hosts dentro de um bloco intermediário. Não há descoberta automática de redes roteadas nem alterações de rotas/firewall. O limite de 100 alvos cadastrados permanece.

## v0.4.0 preview — Painel organizado e identificação
Visão geral com filtros, descoberta, inventário, histórico e configurações em telas separadas. A rede física com rota padrão é priorizada; o usuário confirma cada bloco local autorizado. O tipo manual é preservado. Dados técnicos são recolhidos por padrão. A identificação usa DNS, MAC local, portas TCP, rota padrão do Windows e títulos HTTP(S) específicos do produto, quando disponíveis. Consultas HTTP são limitadas, sem login, redirecionamentos ou desativação da validação TLS. O cache ARP não comprova presença: candidatos sem ICMP só são incluídos se um serviço TCP responder. ONVIF, SNMP, descoberta roteada e validação manual em Windows permanecem pendentes. O limite de 100 alvos cadastrados permanece. Não se deve publicar dados da rede real.

## v0.5.0 — Entrega de portfólio
- Layout com visão geral, descoberta, inventário, histórico e configurações.
- Identificação combina DNS, MAC/OUI offline, portas TCP, títulos web, gateway local, NetBIOS e anúncios de serviços.
- Em **Visão geral**, marque **Incluir descoberta ampliada** apenas quando tiver autorização para consultar todo o segmento físico, depois clique em **Identificar dispositivos**. Em Descoberta, a mesma opção pode ser ativada para o segmento da interface escolhida. A opção vem desmarcada e o programa não faz descoberta ampliada automaticamente ao iniciar.
- ONVIF identifica transmissores de vídeo (câmera ou encoder); mDNS encontra anúncios como IPP, impressão e multimídia; SSDP usa tipos de dispositivos UPnP; NetBIOS consulta nomes/serviços dos IPs locais cadastrados. Não se utilizam credenciais, streams de vídeo, painéis administrativos, ou URLs anunciadas. Multicast restrito ao enlace local, e respostas limitadas aos IPs autorizados. MACs privados, dispositivos sem resposta, VLANs e serviços desativados limitam o reconhecimento. Tipos conflitantes permanecem desconhecidos.
- No inventário, escolha o tipo manualmente quando necessário e configure Ping/TCP/HTTP conforme um serviço autorizado. O estado de monitoramento corresponde ao teste escolhido, não à certeza de que o aparelho está desligado. Últimas respostas de identificação aparecem nos dados técnicos.
- A instalação Windows é distribuída como artefato ZIP de GitHub Actions, contendo o EXE; não é assinada. Testes automatizados não substituem validação no ambiente real. SNMP, integração administrativa com roteadores e descoberta de outras redes roteadas não fazem parte desta entrega.
