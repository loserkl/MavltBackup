/**
 * Compatibility barrel re-exporting focused secondary view modules.
 */
export {
  renderTopbarProgress,
  renderAlertsPostureStrip,
  renderNotificationHistory,
  readDesktopPermission,
  renderNotifySettings,
  clearNotifyAction,
  handleNotification,
  applyEmailPreset,
  renderEmailSettings,
  handleEmailFormSubmit,
  handleTestEmail,
  applyMonitorIntervalPreset,
  renderMonitorSettings,
  renderMonitorServersList,
  handleMonitorFormSubmit,
  handleRunMonitorNow,
  setEmailFormDirty,
  setMonitorFormDirty,
  resetAlertFormsDirty,
  renderWebhooks,
  exportLiveLogs,
  syncLiveLogPauseBtn,
  renderLiveLogs,
} from './alerts_logs.js';
export {
  renderOverviewChrome,
  renderOverviewAlerts,
  renderOverviewStorageAndUpcoming,
  renderOverviewQuickJobs,
  renderOverviewServers,
  renderOverviewRunsAndChart,
} from './overview.js';
export {
  exportRunsCsv,
  renderRunsTable,
  resetRunsFilters,
  setRunsStatusFilter,
  exportTransfersCsv,
  renderTransfersTable,
  resetTransfersFilters,
  setTransfersStatusFilter,
  toggleTransfersEncryptedOnly,
} from './ledger.js';
export {
  renderSecurityPolicyUI,
  renderLocalSshKeysList,
  exportAuditCsv,
  renderAuditLogs,
  renderSecurity,
  renderGeneralSettingsUI,
  renderLocalBackupSection,
  downloadDiagnosticBundle,
  renderSecurityCheckup,
} from './security_view.js';
