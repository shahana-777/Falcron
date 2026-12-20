/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useState, useEffect } from 'react';
import { Navbar } from './components/Navbar';
import { Hero } from './components/Hero';
import { HowItWorks } from './components/HowItWorks';
import { LiveMonitor } from './components/LiveMonitor';
import { Features } from './components/Features';
import { Footer } from './components/Footer';
import { LoginPage } from './components/LoginPage';
import {
  AuthSession,
  getStoredSession,
  verifySession,
  logoutSession,
} from './services/auth';

export default function App() {
  const [activeSection, setActiveSection] = useState<string>('overview');
  const [session, setSession] = useState<AuthSession | null>(() => getStoredSession());
  const [isVerifyingSession, setIsVerifyingSession] = useState<boolean>(() =>
    Boolean(getStoredSession()) ||
    window.location.hash.includes('access_token=') ||
    window.location.search.includes('code=')
  );

  // Verify existing session token against FastAPI gateway on mount
  useEffect(() => {
    let active = true;
    (async () => {
      const verified = await verifySession();
      if (active) {
        setSession(verified);
        setIsVerifyingSession(false);
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  // Scroll listener to update active section in navbar
  useEffect(() => {
    if (!session) return;
    const handleScroll = () => {
      const sections = ['overview', 'how-it-works', 'live-monitor', 'security'];
      const scrollPosition = window.scrollY + 200;

      for (const sectionId of sections) {
        const el = document.getElementById(sectionId);
        if (el) {
          const top = el.offsetTop;
          const height = el.offsetHeight;
          if (scrollPosition >= top && scrollPosition < top + height) {
            setActiveSection(sectionId);
            break;
          }
        }
      }
    };

    window.addEventListener('scroll', handleScroll, { passive: true });
    return () => window.removeEventListener('scroll', handleScroll);
  }, [session]);

  const handleLogout = async () => {
    await logoutSession();
    setSession(null);
  };

  if (isVerifyingSession) {
    return (
      <div className="min-h-screen bg-circuit-grid flex items-center justify-center text-sm font-mono text-[#57534E]">
        Verifying FALCRON session token...
      </div>
    );
  }

  if (!session) {
    return <LoginPage onLoginSuccess={(newSession) => setSession(newSession)} />;
  }

  const scrollTo = (id: string) => {
    const el = document.getElementById(id);
    if (el) {
      el.scrollIntoView({ behavior: 'smooth' });
    }
  };

  return (
    <div className="min-h-screen bg-[#F5F2EB] text-[#18181B] font-sans antialiased selection:bg-[#E31B23] selection:text-white">
      {/* Top Navbar */}
      <Navbar
        onNavigateToMonitor={() => scrollTo('live-monitor')}
        activeSection={activeSection}
        session={session}
        onLogout={handleLogout}
      />

      {/* Main Content Sections */}
      <main>
        {/* Hero Section */}
        <Hero
          onExploreData={() => scrollTo('live-monitor')}
          onExploreHowItWorks={() => scrollTo('how-it-works')}
        />

        {/* How It Works (5-step timeline) */}
        <HowItWorks />

        {/* Live Monitor (Device Cards + Threat Feed) */}
        <LiveMonitor />

        {/* Security Capabilities Grid (6 cards) */}
        <Features />
      </main>

      {/* Footer */}
      <Footer />
    </div>
  );
}
