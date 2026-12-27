// Supabase Edge Function: admin-users
// Lets a workspace admin create / manage issued "ID + password" accounts.
// Deploy: Supabase Dashboard -> Edge Functions -> admin-users (paste this file),
// or: npx supabase functions deploy admin-users --project-ref <your-project-ref>
//
// The caller must be signed in and have profiles.role = 'admin'.
// Service-role credentials stay inside this function and never reach the browser.

import { createClient } from 'npm:@supabase/supabase-js@2';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
};

const json = (status: number, body: Record<string, unknown>) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, 'Content-Type': 'application/json' },
  });

const USERNAME_RE = /^[A-Za-z0-9_.-]{3,24}$/;

function serviceKey(): string {
  const direct = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY');
  if (direct) return direct;
  // Newer Supabase projects expose the secret key inside SUPABASE_SECRET_KEYS (JSON).
  try {
    const parsed = JSON.parse(Deno.env.get('SUPABASE_SECRET_KEYS') || '{}');
    return parsed.default || Object.values(parsed)[0] || '';
  } catch {
    return '';
  }
}

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders });
  if (req.method !== 'POST') return json(405, { error: 'Method not allowed.' });

  try {
    const supabaseUrl = Deno.env.get('SUPABASE_URL') || '';
    const secret = serviceKey();
    if (!supabaseUrl || !secret) return json(500, { error: 'Server is missing Supabase credentials.' });

    const admin = createClient(supabaseUrl, secret, {
      auth: { autoRefreshToken: false, persistSession: false },
    });

    // 1) Identify the caller from their access token.
    const token = (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '').trim();
    if (!token) return json(401, { error: 'Sign in to continue.' });
    const { data: userData, error: userError } = await admin.auth.getUser(token);
    if (userError || !userData?.user) return json(401, { error: 'Your session expired. Sign in again.' });
    const callerId = userData.user.id;

    // 2) Only workspace admins may manage accounts.
    const { data: caller, error: callerError } = await admin
      .from('profiles')
      .select('role')
      .eq('id', callerId)
      .maybeSingle();
    if (callerError) return json(500, { error: 'Could not verify your account.' });
    if (!caller || caller.role !== 'admin') return json(403, { error: 'Only workspace admins can manage accounts.' });

    const body = await req.json().catch(() => null);
    if (!body || typeof body !== 'object') return json(400, { error: 'Invalid request.' });
    const action = String((body as Record<string, unknown>).action || '');

    const { data: settings } = await admin
      .from('app_settings')
      .select('id_email_domain')
      .eq('id', true)
      .maybeSingle();
    const idDomain = String(settings?.id_email_domain || 'users.spt.local').trim().toLowerCase();

    if (action === 'create') {
      const username = String((body as Record<string, unknown>).username || '').trim();
      const password = String((body as Record<string, unknown>).password || '');
      const displayName = String((body as Record<string, unknown>).displayName || '').trim().slice(0, 80);
      const role = (body as Record<string, unknown>).role === 'admin' ? 'admin' : 'member';
      if (!USERNAME_RE.test(username)) {
        return json(400, { error: 'ID must be 3–24 characters: letters, numbers, dot, dash or underscore.' });
      }
      if (password.length < 6 || password.length > 200) {
        return json(400, { error: 'Password must be between 6 and 200 characters.' });
      }
      const { data: existing } = await admin
        .from('profiles')
        .select('id')
        .ilike('username', username)
        .maybeSingle();
      if (existing) return json(409, { error: 'That ID is already taken.' });

      const email = `${username.toLowerCase()}@${idDomain}`;
      const { data: created, error: createError } = await admin.auth.admin.createUser({
        email,
        password,
        email_confirm: true,
        user_metadata: { username, display_name: displayName || username },
      });
      if (createError || !created?.user) {
        const msg = String(createError?.message || '');
        if (/already|exists|registered/i.test(msg)) return json(409, { error: 'That ID is already taken.' });
        return json(400, { error: msg || 'Could not create the account.' });
      }

      if (role === 'admin') {
        await admin.from('profiles').update({ role }).eq('id', created.user.id);
      }
      const { data: profile } = await admin
        .from('profiles')
        .select('id, username, display_name, email, role, created_at')
        .eq('id', created.user.id)
        .maybeSingle();
      if (!profile) {
        return json(500, {
          error: 'Account created, but its profile is missing. Make sure the setup SQL (handle_new_user trigger) was run in Supabase.',
        });
      }
      return json(201, { user: profile });
    }

    if (action === 'reset-password') {
      const userId = String((body as Record<string, unknown>).userId || '');
      const password = String((body as Record<string, unknown>).password || '');
      if (!userId) return json(400, { error: 'Missing user.' });
      if (password.length < 6 || password.length > 200) {
        return json(400, { error: 'Password must be between 6 and 200 characters.' });
      }
      const { error } = await admin.auth.admin.updateUserById(userId, { password });
      if (error) return json(400, { error: error.message || 'Could not update the password.' });
      return json(200, { ok: true });
    }

    if (action === 'set-role') {
      const userId = String((body as Record<string, unknown>).userId || '');
      const rawRole = (body as Record<string, unknown>).role;
      const role = rawRole === 'admin' ? 'admin' : rawRole === 'member' ? 'member' : '';
      if (!userId || !role) return json(400, { error: 'Invalid role change.' });
      if (userId === callerId) return json(400, { error: 'You cannot change your own role.' });
      if (role === 'member') {
        const { data: admins } = await admin.from('profiles').select('id').eq('role', 'admin');
        if ((admins || []).length <= 1) return json(400, { error: 'Keep at least one admin account.' });
      }
      const { error } = await admin.from('profiles').update({ role }).eq('id', userId);
      if (error) return json(400, { error: 'Could not update the role.' });
      return json(200, { ok: true });
    }

    if (action === 'delete') {
      const userId = String((body as Record<string, unknown>).userId || '');
      if (!userId) return json(400, { error: 'Missing user.' });
      if (userId === callerId) return json(400, { error: 'You cannot delete your own account.' });
      const { error } = await admin.auth.admin.deleteUser(userId);
      if (error) return json(400, { error: error.message || 'Could not delete the account.' });
      return json(200, { ok: true });
    }

    return json(400, { error: 'Unknown action.' });
  } catch (err) {
    console.error('admin-users failed:', err);
    return json(500, { error: 'Unexpected server error.' });
  }
});
