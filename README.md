# Infra Monitor

**Monitoramento de infraestrutura local e inventário de dispositivos para Windows.**

[![Checks](https://github.com/mauriciiodev/infra-monitor/actions/workflows/checks.yml/badge.svg?branch=main)](https://github.com/mauriciiodev/infra-monitor/actions/workflows/checks.yml)
[![Windows installer](https://github.com/mauriciiodev/infra-monitor/actions/workflows/installer.yml/badge.svg?branch=main)](https://github.com/mauriciiodev/infra-monitor/actions/workflows/installer.yml)

## Visão geral

Projeto de portfólio que reúne descoberta de dispositivos em redes locais autorizadas, diagnóstico de disponibilidade e latência, inventário e monitoramento em um aplicativo desktop com painel web.

A versão 0.5.0 é uma entrega de pré-lançamento. O build e os testes automatizados desta versão foram aprovados no Windows e no Linux; a identificação ampliada ainda requer validação em redes reais.

## Download e demonstração

- [Versões e instaladores (Releases)](https://github.com/mauriciiodev/infra-monitor/releases)
- [Instalador 0.5.0 compilado e validado no CI (ZIP)](https://github.com/mauriciiodev/infra-monitor/actions/runs/47943830266/artifacts/16115037236) — requer conta GitHub e está sujeito à expiração do artefato.
- [Fluxo de compilação Windows](https://github.com/mauriciiodev/infra-monitor/actions/workflows/installer.yml)
- [Roadmap](https://github.com/mauriciiodev/infra-monitor/issues/2)

O pré-lançamento distribui o EXE para Windows x64, sem assinatura digital. Não requer instalação separada do Node.js. Feche a versão em execução antes de instalar a atualização. Os dados de configuração são armazenados localmente no diretório de dados do Electron.

A captura de demonstração, quando disponível nos artefatos e na Release, é produzida pelo aplicativo em modo Demo com dados sintéticos, sem consultar a rede real.

## Funcionalidades

| Área | Recursos |
| --- | --- |
| Painel | Online, sem resposta e instável; pesquisa, filtros e latência |
| Descoberta | Seleção de interface e blocos locais autorizados, inclusive redes /20 divididas em blocos |
| Identificação | DNS, MAC/OUI offline, gateway, serviços TCP, títulos web, NetBIOS, mDNS, SSDP e ONVIF |
| Inventário | Edição de nomes, grupos e tipos manuais; detalhes técnicos recolhidos |
| Monitoramento | ICMP, TCP e HTTP, histórico local e impressão de relatórios |
| Desktop | Janela compacta/expandida, bandeja, opacidade e inicialização opcional |
| Web | Sessão local somente leitura; HTTPS remoto opcional com configuração administrativa |

## Primeiros passos

1. Abra o aplicativo e selecione **Abrir painel**.
2. Em **Descoberta**, escolha uma interface física e um bloco da rede em que possui autorização. Confirme a autorização antes de buscar.
3. Selecione os dispositivos desejados e adicione-os ao inventário.
4. Em **Visão geral**, clique em **Identificar dispositivos**. Ative **Incluir descoberta ampliada** somente se houver autorização para consultar todo o segmento físico.
5. Em **Inventário**, revise ou defina manualmente os tipos que não puderam ser reconhecidos.

A categoria automática é uma estimativa. Portas abertas e fabricantes não garantem o tipo físico do equipamento. ONVIF indica transmissor de vídeo, que pode ser câmera ou encoder. A ausência de resposta não comprova desligamento.

## Arquitetura

```mermaid
flowchart LR
    U[Operador autorizado] --> E[Cliente Electron]
    E --> S[Servidor Node.js local]
    S --> P[Monitoramento ICMP/TCP/HTTP]
    S --> D[Descoberta e identificação local]
    S --> H[Configuração e histórico JSON]
    S --> W[Painel web somente leitura]
```

**Stack:** JavaScript, Node.js 22, Electron, HTML/CSS, protocolos de rede, NSIS e GitHub Actions.

## Executar em modo de desenvolvimento

Com Node.js 22 instalado:

```sh
npm install
npm test
npm run desktop
```

Para visualizar o painel com dados fictícios:

```sh
npm start
```

Acesse http://127.0.0.1:8787. O modo de demonstração é o padrão do servidor independente. No modo real independente, configure `config.local.json` (a partir do exemplo), `INFRA_DEMO=0` e um `INFRA_TOKEN` único com pelo menos 24 caracteres. Não publique esse arquivo nem o token.

```sh
npm run build:windows -- --publish never
```

## Segurança, privacidade e limitações

- Descoberta apenas em redes IPv4 privadas diretamente conectadas e autorizadas. Cada busca verifica no máximo 256 endereços; até 100 alvos cadastrados.
- A descoberta ampliada é opcional e exige autorização sobre o segmento. Não tenta acessar administrativamente o roteador, autenticar dispositivos, seguir URLs anunciadas ou acessar streams de vídeo.
- O painel usa autenticação local e o aplicativo Electron mantém isolamento de contexto. Não exponha o servidor à internet. HTTPS remoto opcional requer certificados e configuração local explícita.
- Dados de fabricantes consultados offline. Não compartilhe configurações reais, relatórios, endereços ou credenciais.
- SNMP e descoberta de redes roteadas estão fora desta entrega. Equipamentos silenciosos ou com evidências conflitantes podem continuar sem identificação.
- O instalador ainda não é assinado. Os testes hospedados não equivalem à homologação em ambiente de produção nem a uma auditoria de segurança.
- O repositório está disponível para avaliação de portfólio; não foi concedida licença de redistribuição.

Consulte o [histórico de desenvolvimento](JORNADA_INFRA_MONITOR.md) e os [testes](test/) para detalhes técnicos.
