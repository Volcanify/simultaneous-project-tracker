/*
 * Simultaneous Project Tracker — cloud configuration (GitHub Pages + Supabase).
 *
 * Local mode (http://localhost:4173) keeps using the Node server and its SQLite
 * database. This file only powers "cloud mode", which is selected automatically on
 * GitHub Pages (or locally when you add ?cloud=1 to the URL).
 *
 * Fill in the two values below from your Supabase project:
 *   Supabase Dashboard -> Project Settings -> API
 *     supabaseUrl      = "Project URL"               e.g. https://abcdefghijklm.supabase.co
 *     supabaseAnonKey  = "anon public" / "Publishable" key
 *
 * Both values are safe to publish in this file: they identify the project to the
 * browser. Real protection comes from Row Level Security (see supabase/README or
 * the main README). Never put the service_role / secret key here.
 */
window.SPT_CONFIG = {
  supabaseUrl: 'https://qhoctwmgmiopdyghfgmk.supabase.co',
  supabaseAnonKey: 'sb_publishable_3oNq_me_cKnqrbykywfH1w_ajwoIooE',

  // Optional: used only if the app_settings row cannot be read. The same value
  // lives in Supabase (table app_settings) and can be changed there at any time.
  idEmailDomain: 'users.spt.local',
  allowedEmailDomains: [],

  // 'local' | 'supabase' — leave empty for automatic detection.
  backend: '',
};
