import { motion } from 'framer-motion';
import {
  ArrowRight,
  BrainCircuit,
  Cpu,
  Database,
  FileBarChart2,
  Lock,
  Network,
  ShieldCheck,
  Swords,
} from 'lucide-react';
import { Link } from 'react-router-dom';
import { CyberTwinLogo } from '../components/CyberTwinLogo';
import { useAuth } from '../hooks/useAuth';

const WORKFLOW_STEPS = [
  { step: '01', title: 'Simulate', desc: 'Launch controlled virtual brute-force, port scan, DDoS-like, or data transfer scenarios.' },
  { step: '02', title: 'Monitor', desc: 'Stream packet rates, port probes, failed logins, and server load over WebSockets.' },
  { step: '03', title: 'Detect', desc: 'Isolation Forest flags statistical deviations from learned baseline traffic.' },
  { step: '04', title: 'Predict Risk', desc: 'Random Forest & behavioral scoring estimate threat category and 0–100 risk.' },
  { step: '05', title: 'Defend', desc: 'Apply virtual rate limits, firewall rules, account lockouts, or node isolation.' },
  { step: '06', title: 'Validate', desc: 'Re-run identical attack conditions and measure before-and-after security gains.' },
];

const FEATURE_CARDS = [
  {
    icon: Network,
    title: 'Interactive Digital Twin Topology',
    desc: 'Build, connect, and inspect virtual routers, firewalls, web servers, and databases in real time using React Flow & NetworkX.',
  },
  {
    icon: Swords,
    title: 'Safe Attack Simulation Lab',
    desc: 'Execute controlled virtual attack patterns strictly inside RFC 5737 documentation ranges—zero public network exposure.',
  },
  {
    icon: BrainCircuit,
    title: 'Hybrid AI/ML Threat Engine',
    desc: 'Combines Scikit-learn Isolation Forest anomaly detection with Random Forest classification and explainable feature drivers.',
  },
  {
    icon: ShieldCheck,
    title: 'Defence Validation Center',
    desc: 'Test countermeasures directly inside the twin and quantify blocked requests, server load relief, and risk reduction.',
  },
  {
    icon: FileBarChart2,
    title: 'Audit-Ready PDF & CSV Reports',
    desc: 'Export comprehensive security assessment reports with topology summaries, AI scores, and before/after defence charts.',
  },
  {
    icon: Lock,
    title: 'Enterprise Security Controls',
    desc: 'Bcrypt credential hashing, JWT session protection, strict input sanitization, and immutable administrative audit logs.',
  },
];

const TECH_STACK = [
  { name: 'React + TypeScript', role: 'Command UI' },
  { name: 'React Flow + Recharts', role: 'Twin Topology & Analytics' },
  { name: 'FastAPI + WebSockets', role: 'Async Simulation API' },
  { name: 'NetworkX', role: 'Graph Routing Engine' },
  { name: 'Scikit-learn & Pandas', role: 'Isolation & Random Forest' },
  { name: 'SQLAlchemy + SQLite', role: 'PostgreSQL-Ready ORM' },
];

export function LandingPage() {
  const { user } = useAuth();

  return (
    <div className="min-h-screen bg-[#0F1115] text-[#F4F4F6]">
      {/* Sticky Minimalist Navbar */}
      <header className="sticky top-0 z-40 bg-[#0F1115]/90 backdrop-blur-md border-b border-[#2E3440]">
        <div className="max-w-7xl mx-auto px-5 sm:px-8 h-16 flex items-center justify-between">
          <Link to="/">
            <CyberTwinLogo size={32} />
          </Link>

          <nav className="hidden md:flex items-center gap-8 text-sm text-[#A1A1AA]">
            <a href="#features" className="hover:text-[#F4F4F6] transition">Features</a>
            <a href="#workflow" className="hover:text-[#F4F4F6] transition">How It Works</a>
            <a href="#stack" className="hover:text-[#F4F4F6] transition">Architecture</a>
            <a href="#project-info" className="hover:text-[#F4F4F6] transition">About</a>
          </nav>

          <div className="flex items-center gap-3">
            <Link
              to={user ? '/app/simulations' : '/login'}
              className="px-4 py-2 rounded-lg bg-[#00F0FF] text-[#0F1115] text-sm font-semibold hover:opacity-90 transition"
            >
              {user ? 'Launch Lab' : 'Start Simulation'}
            </Link>
          </div>
        </div>
      </header>

      {/* Hero Section */}
      <section className="relative overflow-hidden border-b border-[#2E3440]">
        {/* Subtle radial neon glow behind hero (opacity: 0.12) */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -top-24 left-1/2 -translate-x-1/2 w-[780px] h-[420px] rounded-full blur-3xl"
          style={{ background: 'radial-gradient(circle, rgba(0,240,255,0.12) 0%, rgba(18,18,18,0) 70%)' }}
        />

        <div className="max-w-7xl mx-auto px-5 sm:px-8 py-20 lg:py-28 grid lg:grid-cols-12 gap-12 items-center relative">
          <div className="lg:col-span-6 space-y-6">
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-[#1A1D24] border border-[#2E3440] text-xs font-mono text-[#00F0FF]">
              <span>DIGITAL TWIN CYBERSECURITY PLATFORM</span>
            </div>

            <h1 className="text-4xl sm:text-5xl lg:text-6xl font-bold leading-[1.08] tracking-tight text-[#F4F4F6]">
              Simulate attacks.
              <br />
              <span className="text-[#00F0FF]">Validate defences</span> before impact.
            </h1>

            <p className="text-base sm:text-lg text-[#A1A1AA] max-w-xl leading-relaxed">
              CYBER TWIN builds an isolated virtual replica of your network topology to test controlled cyberattack
              scenarios, estimate threat risk with machine learning, and prove defensive effectiveness before
              deploying changes to production.
            </p>

            <div className="flex flex-wrap items-center gap-4 pt-2">
              <Link
                to={user ? '/app/simulations' : '/login'}
                className="inline-flex items-center gap-2 px-6 py-3.5 rounded-lg bg-[#00F0FF] text-[#0F1115] font-semibold text-sm hover:opacity-90 transition"
              >
                <span>Start Simulation</span>
                <ArrowRight className="w-4 h-4" />
              </Link>
              <Link
                to={user ? '/app/dashboard' : '/login'}
                className="inline-flex items-center gap-2 px-6 py-3.5 rounded-lg bg-transparent border border-[#2E3440] text-[#F4F4F6] font-medium text-sm hover:border-[#00F0FF]/60 transition"
              >
                <span>Explore Dashboard</span>
              </Link>
            </div>
          </div>

          {/* Animated Virtual Network Twin Illustration */}
          <div className="lg:col-span-6">
            <div className="relative rounded-2xl bg-[#1A1D24] border border-[#2E3440] p-6">
              <div className="flex items-center justify-between pb-4 mb-4 border-b border-[#2E3440]">
                <div className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-full bg-[#00F0FF]" />
                  <span className="text-xs font-mono text-[#F4F4F6]">VIRTUAL TWIN TELEMETRY PREVIEW</span>
                </div>
                <span className="text-[11px] font-mono text-[#00F0FF] px-2 py-0.5 rounded bg-[#00F0FF]/10 border border-[#00F0FF]/30">
                  192.0.2.0/24
                </span>
              </div>

              <svg viewBox="0 0 520 270" className="w-full h-auto" aria-label="Animated Virtual Network Illustration">
                {/* Links */}
                <line x1="75" y1="135" x2="195" y2="135" stroke="#2E3440" strokeWidth="2" />
                <line x1="195" y1="135" x2="320" y2="65" stroke="#2E3440" strokeWidth="2" />
                <line x1="195" y1="135" x2="320" y2="205" stroke="#2E3440" strokeWidth="2" />
                <line x1="320" y1="65" x2="445" y2="135" stroke="#2E3440" strokeWidth="2" />
                <line x1="320" y1="205" x2="445" y2="135" stroke="#2E3440" strokeWidth="2" />

                {/* Animated telemetry pulses */}
                <motion.g
                  initial={{ x: 75, y: 135 }}
                  animate={{ x: [75, 195, 320, 445], y: [135, 135, 65, 135] }}
                  transition={{ duration: 3.2, repeat: Infinity, ease: 'linear' }}
                >
                  <circle cx={0} cy={0} r={4} fill="#00F0FF" />
                </motion.g>
                <motion.g
                  initial={{ x: 75, y: 135 }}
                  animate={{ x: [75, 195, 320], y: [135, 135, 205] }}
                  transition={{ duration: 2.4, repeat: Infinity, ease: 'linear', delay: 0.8 }}
                >
                  <circle cx={0} cy={0} r={3.5} fill="#EF4444" />
                </motion.g>

                {/* Virtual Nodes */}
                {[
                  { x: 75, y: 135, label: 'Gateway', ip: '192.0.2.1', color: '#00F0FF' },
                  { x: 195, y: 135, label: 'Firewall', ip: '192.0.2.2', color: '#10B981' },
                  { x: 320, y: 65, label: 'Web Server', ip: '192.0.2.20', color: '#00F0FF' },
                  { x: 320, y: 205, label: 'DB Server', ip: '192.0.2.30', color: '#F59E0B' },
                  { x: 445, y: 135, label: 'Admin SOC', ip: '192.0.2.40', color: '#10B981' },
                ].map((n) => (
                  <g key={n.label}>
                    <rect
                      x={n.x - 46}
                      y={n.y - 26}
                      width="92"
                      height="52"
                      rx="8"
                      fill="#0F1115"
                      stroke={n.color}
                      strokeWidth="1.4"
                    />
                    <text x={n.x} y={n.y - 4} textAnchor="middle" fill="#F4F4F6" fontSize="11" fontWeight="600">
                      {n.label}
                    </text>
                    <text x={n.x} y={n.y + 13} textAnchor="middle" fill="#A1A1AA" fontSize="9.5" fontFamily="monospace">
                      {n.ip}
                    </text>
                  </g>
                ))}
              </svg>

              <div className="mt-4 pt-4 border-t border-[#2E3440] grid grid-cols-3 gap-3 text-center">
                <div className="p-2.5 rounded-lg bg-[#0F1115] border border-[#2E3440]">
                  <div className="text-xs text-[#A1A1AA]">Anomaly Engine</div>
                  <div className="text-sm font-semibold text-[#00F0FF] mt-0.5">Isolation Forest</div>
                </div>
                <div className="p-2.5 rounded-lg bg-[#0F1115] border border-[#2E3440]">
                  <div className="text-xs text-[#A1A1AA]">Classifier</div>
                  <div className="text-sm font-semibold text-[#F4F4F6] mt-0.5">Random Forest</div>
                </div>
                <div className="p-2.5 rounded-lg bg-[#0F1115] border border-[#2E3440]">
                  <div className="text-xs text-[#A1A1AA]">Validation</div>
                  <div className="text-sm font-semibold text-[#00F0FF] mt-0.5">Before vs After</div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* High-Contrast Stats Band */}
      <section className="border-b border-[#2E3440] bg-[#1A1D24]/40">
        <div className="max-w-7xl mx-auto px-5 sm:px-8 py-12 grid grid-cols-2 lg:grid-cols-4 gap-8">
          {[
            { value: '4', label: 'Controlled Attack Scenarios' },
            { value: '6', label: 'Testable Virtual Defences' },
            { value: '0–100', label: 'Explainable ML Risk Scoring' },
            { value: '100%', label: 'Isolated RFC 5737 Sandbox' },
          ].map((stat) => (
            <div key={stat.label} className="space-y-1">
              <div className="text-3xl sm:text-4xl font-bold font-display text-[#00F0FF]">{stat.value}</div>
              <div className="text-sm text-[#A1A1AA]">{stat.label}</div>
            </div>
          ))}
        </div>
      </section>

      {/* 3-Column Feature Grid */}
      <section id="features" className="max-w-7xl mx-auto px-5 sm:px-8 py-20">
        <div className="max-w-2xl mb-12 space-y-3">
          <div className="text-xs font-mono uppercase tracking-widest text-[#00F0FF]">Core Capabilities</div>
          <h2 className="text-3xl sm:text-4xl font-bold text-[#F4F4F6]">
            Built like an enterprise SOC command center.
          </h2>
          <p className="text-[#A1A1AA]">
            Every module connects to a live FastAPI simulation backend, NetworkX graph twin, and trained ML models.
          </p>
        </div>

        <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-6">
          {FEATURE_CARDS.map((card) => {
            const Icon = card.icon;
            return (
              <div
                key={card.title}
                className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-6 hover:border-[#00F0FF]/60 transition-colors"
              >
                <div className="w-10 h-10 rounded-lg bg-[#0F1115] border border-[#2E3440] flex items-center justify-center mb-4">
                  <Icon className="w-5 h-5 text-[#00F0FF]" />
                </div>
                <h3 className="text-lg font-semibold text-[#F4F4F6] mb-2">{card.title}</h3>
                <p className="text-sm text-[#A1A1AA] leading-relaxed">{card.desc}</p>
              </div>
            );
          })}
        </div>
      </section>

      {/* How the System Works */}
      <section id="workflow" className="border-y border-[#2E3440] bg-[#1A1D24]/30 py-20">
        <div className="max-w-7xl mx-auto px-5 sm:px-8">
          <div className="max-w-2xl mb-12 space-y-3">
            <div className="text-xs font-mono uppercase tracking-widest text-[#00F0FF]">Closed-Loop Lifecycle</div>
            <h2 className="text-3xl sm:text-4xl font-bold text-[#F4F4F6]">
              Simulate → Monitor → Detect → Predict → Defend → Validate
            </h2>
          </div>

          <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-5">
            {WORKFLOW_STEPS.map((s) => (
              <div key={s.step} className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5">
                <div className="text-xs font-mono text-[#00F0FF] mb-2">STEP {s.step}</div>
                <h3 className="text-lg font-semibold text-[#F4F4F6] mb-1.5">{s.title}</h3>
                <p className="text-sm text-[#A1A1AA] leading-relaxed">{s.desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Technology Stack & Project Info */}
      <section id="stack" className="max-w-7xl mx-auto px-5 sm:px-8 py-20 space-y-16">
        <div>
          <div className="max-w-2xl mb-10 space-y-3">
            <div className="text-xs font-mono uppercase tracking-widest text-[#00F0FF]">Technology Stack</div>
            <h2 className="text-3xl font-bold text-[#F4F4F6]">Modern full-stack engineering & ML pipeline</h2>
          </div>

          <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-4">
            {TECH_STACK.map((item) => (
              <div
                key={item.name}
                className="flex items-center justify-between p-4 rounded-xl bg-[#1A1D24] border border-[#2E3440]"
              >
                <div>
                  <div className="text-sm font-semibold text-[#F4F4F6]">{item.name}</div>
                  <div className="text-xs text-[#A1A1AA] mt-0.5">{item.role}</div>
                </div>
                <Cpu className="w-4 h-4 text-[#00F0FF]" />
              </div>
            ))}
          </div>
        </div>

        <div id="project-info" className="rounded-2xl bg-[#1A1D24] border border-[#2E3440] p-8 grid md:grid-cols-3 gap-8">
          <div className="md:col-span-2 space-y-3">
            <div className="inline-flex items-center gap-2 text-xs font-mono text-[#00F0FF]">
              <Database className="w-3.5 h-3.5" />
              <span>ACADEMIC ENGINEERING & ETHICAL SAFETY</span>
            </div>
            <h3 className="text-2xl font-bold text-[#F4F4F6]">
              Transparent AI Risk Estimation — Never Unverified Hype
            </h3>
            <p className="text-sm text-[#A1A1AA] leading-relaxed">
              CYBER TWIN estimates potential cyber risk from simulated telemetry and trained machine learning models.
              Anomaly detection highlights statistical deviation from normal traffic and is explicitly presented as a
              risk indicator—not definitive proof of compromise. All simulations run exclusively within isolated virtual
              documentation subnets (192.0.2.0/24).
            </p>
          </div>
          <div className="flex flex-col justify-center items-start md:items-end gap-3">
            <Link
              to={user ? '/app/dashboard' : '/login'}
              className="px-6 py-3 rounded-lg bg-[#00F0FF] text-[#0F1115] font-semibold text-sm hover:opacity-90 transition"
            >
              Open Command Center
            </Link>
            <span className="text-xs text-[#A1A1AA]">Local demo credentials available on login</span>
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="border-t border-[#2E3440] bg-[#0F1115] py-10">
        <div className="max-w-7xl mx-auto px-5 sm:px-8 flex flex-col sm:flex-row items-center justify-between gap-4">
          <CyberTwinLogo size={28} />
          <p className="text-xs text-[#A1A1AA] text-center sm:text-right">
            CYBER TWIN — AI-Driven Digital Twin Framework for Controlled Cyberattack Simulation & Defence Validation.
          </p>
        </div>
      </footer>
    </div>
  );
}
