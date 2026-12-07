# Infra Monitor

[![Checks](https://github.com/mauriciiodev/infra-monitor/actions/workflows/checks.yml/badge.svg)](https://github.com/mauriciiodev/infra-monitor/actions/workflows/checks.yml)

Local infrastructure monitoring preview for authorized devices.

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
