import { useEffect, useState } from 'react';
import { AuthPortal } from './components/AuthPortal';
import { LandingPage } from './components/LandingPage';
import { subscribeFirebaseAuth } from './lib/firebase';
import {
  fetchLiveHealth,
  fetchSession,
  type AuthSession,
  type LiveHealth,
} from './lib/saasApi';
import './landing.css';

export default function App() {
  const [authOpen, setAuthOpen] = useState(false);
  const [authMode, setAuthMode] = useState<'login' | 'register'>('login');
  const [session, setSession] = useState<AuthSession | null>(null);
  const [health, setHealth] = useState<LiveHealth | null>(null);

  useEffect(() => {
    let active = true;
    void Promise.all([fetchLiveHealth(), fetchSession()]).then(([h, s]) => {
      if (!active) return;
      if (h) setHealth(h);
      if (s && s.username && s.username !== 'local-admin' && s.username !== 'anonymous') {
        setSession(s);
      } else if (s) {
        setSession((prev) => prev ?? s);
      }
    });

    const unsub = subscribeFirebaseAuth((fbUser) => {
      if (!active) return;
      if (fbUser) {
        setSession({
          auth_enabled: true,
          authenticated: true,
          username: fbUser.displayName || fbUser.email || 'Operator',
          role: 'client',
          owner_id: fbUser.uid,
        });
      }
    });

    return () => {
      active = false;
      unsub();
    };
  }, []);

  const openAuth = (mode: 'login' | 'register') => {
    setAuthMode(mode);
    setAuthOpen(true);
  };

  return (
    <>
      <LandingPage session={session} onOpenAuth={openAuth} />
      <AuthPortal
        open={authOpen}
        initialMode={authMode}
        session={session}
        health={health}
        onClose={() => setAuthOpen(false)}
        onAuthenticated={(next) => setSession(next)}
      />
    </>
  );
}
