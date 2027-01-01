import { createClient, type SupabaseClient } from '@supabase/supabase-js';

const SUPABASE_URL = (import.meta.env.VITE_SUPABASE_URL || 'https://kduerfegaqoocvkqyojp.supabase.co').trim();
const SUPABASE_KEY = (
  import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY ||
  import.meta.env.VITE_SUPABASE_ANON_KEY ||
  'sb_publishable_bX_LxmFb1TSX4fBGeeMGsw_zagOrZT3'
).trim();

export const DOWNLOADS_BUCKET = 'nids-downloads';

export const supabase: SupabaseClient | null =
  SUPABASE_URL && SUPABASE_KEY
    ? createClient(SUPABASE_URL, SUPABASE_KEY, {
        auth: {
          persistSession: false,
          autoRefreshToken: false,
        },
      })
    : null;

export function getSupabaseDownloadUrl(filename: string): string {
  return `${SUPABASE_URL.replace(/\/$/, '')}/storage/v1/object/public/${DOWNLOADS_BUCKET}/${encodeURIComponent(filename)}`;
}

export function getSupabaseKeepaliveUrl(): string {
  return `${SUPABASE_URL.replace(/\/$/, '')}/functions/v1/keepalive`;
}
