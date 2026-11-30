/* Beko Austria Playbook – Zeitsteuerung der Agents (eigener Worker mit Cron-Trigger)
   Variablen: PLAYBOOK_URL (z. B. https://playbook.bekoaustria.com), HUB_KEY (Secret, gleicher Wert wie im Playbook)
   Cron-Trigger: „30 5 * * 1-5“ (UTC = 6:30/7:30 Uhr Wien, werktags) */
export default {
  async scheduled(event, env, ctx){
    ctx.waitUntil(fetch(env.PLAYBOOK_URL.replace(/\/+$/, '') + '/api/agents/cron', { method:'POST', headers:{ 'x-hub-key': env.HUB_KEY } }).then(r => r.text()).then(t => console.log('Agents:', t)));
  },
  async fetch(){ return new Response('Beko Austria Playbook – Agents-Zeitsteuerung', { status: 200 }); }
};
