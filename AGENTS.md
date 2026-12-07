# Development rules
- Build from scratch; never import private project code or data.
- Monitor only explicitly authorized targets; no automatic network scanning by default.
- Keep real targets, credentials and reports out of Git.
- Require authentication and authorization for configuration and monitoring APIs; restrict outbound probes to approved targets.
- Electron: context isolation enabled, sandbox enabled, nodeIntegration disabled, narrow validated IPC; never expose secrets to renderer.
- Mini Monitor must support always-on-top toggle, opacity, drag, persisted bounds, tray, opt-in startup, alerts and expanded details.
- Use synthetic data in demos. Update JORNADA_INFRA_MONITOR.md and validate changes before commits.

- Desktop packaged app must run without external Node.js or terminal. Preserve legacy local targets without copying them into Git. Installer artifacts require successful build and manual validation before stable release.
