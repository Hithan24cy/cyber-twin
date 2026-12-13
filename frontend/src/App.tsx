import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider, useAuth } from './hooks/useAuth';
import { DashboardLayout } from './layouts/DashboardLayout';
import { AIEnginePage } from './pages/AIEnginePage';
import { AdaptiveNetworkBuilderPage } from './pages/AdaptiveNetworkBuilderPage';
import { AttackSimulatorPage } from './pages/AttackSimulatorPage';
import { DashboardPage } from './pages/DashboardPage';
import { DefenceValidationPage } from './pages/DefenceValidationPage';
import { LandingPage } from './pages/LandingPage';
import { LoginPage } from './pages/LoginPage';
import { NetworkTopologyPage } from './pages/NetworkTopologyPage';
import { ReportsPage } from './pages/ReportsPage';
import { SettingsPage } from './pages/SettingsPage';
import { ThreatIntelligencePage } from './pages/ThreatIntelligencePage';
import { AIRiskAnalysisPage } from './pages/security/AIRiskAnalysisPage';
import { AutoFixCenterPage } from './pages/security/AutoFixCenterPage';
import { MalwareScannerPage } from './pages/security/MalwareScannerPage';
import { SecurityHardeningPage } from './pages/security/SecurityHardeningPage';
import { SecurityHistoryPage } from './pages/security/SecurityHistoryPage';
import { SecurityOverviewPage } from './pages/security/SecurityOverviewPage';
import { SecurityReportsPage } from './pages/security/SecurityReportsPage';
import { SecurityVerificationPage } from './pages/security/SecurityVerificationPage';
import { ThreatMonitorPage } from './pages/security/ThreatMonitorPage';
import { VulnerabilityScannerPage } from './pages/security/VulnerabilityScannerPage';

function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="min-h-screen bg-[#0F1115] flex items-center justify-center text-sm text-[#A1A1AA]">
        Initializing CYBER TWIN session...
      </div>
    );
  }
  if (!user) {
    return <Navigate to="/login" replace />;
  }
  return <>{children}</>;
}

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/" element={<LandingPage />} />
          <Route path="/login" element={<LoginPage />} />
          <Route
            path="/app"
            element={
              <ProtectedRoute>
                <DashboardLayout />
              </ProtectedRoute>
            }
          >
            <Route index element={<Navigate to="/app/dashboard" replace />} />
            <Route path="dashboard" element={<DashboardPage />} />
            <Route path="builder" element={<AdaptiveNetworkBuilderPage />} />
            <Route path="topology" element={<NetworkTopologyPage />} />
            <Route path="simulations" element={<AttackSimulatorPage />} />
            <Route path="ai-engine" element={<AIEnginePage />} />
            <Route path="defence" element={<DefenceValidationPage />} />
            <Route path="threats" element={<ThreatIntelligencePage />} />
            <Route path="reports" element={<ReportsPage />} />
            <Route path="settings" element={<SettingsPage />} />
            <Route path="security/overview" element={<SecurityOverviewPage />} />
            <Route path="security/vulnerabilities" element={<VulnerabilityScannerPage />} />
            <Route path="security/malware" element={<MalwareScannerPage />} />
            <Route path="security/monitor" element={<ThreatMonitorPage />} />
            <Route path="security/ai-risk" element={<AIRiskAnalysisPage />} />
            <Route path="security/auto-fix" element={<AutoFixCenterPage />} />
            <Route path="security/hardening" element={<SecurityHardeningPage />} />
            <Route path="security/verification" element={<SecurityVerificationPage />} />
            <Route path="security/history" element={<SecurityHistoryPage />} />
            <Route path="security/reports" element={<SecurityReportsPage />} />
          </Route>
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}

export default App;
