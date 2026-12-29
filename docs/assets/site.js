(() => {
  const root = document.documentElement, form = document.querySelector('.ask'), panes = document.querySelector('.panes'), steps = document.getElementById('steps');
  const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const tool = { copilot: 'Copilot', claude: 'Claude Code', codex: 'Codex' };
  const how = {
    claude: 'The message wakes the session, which reads and answers it.',
    codex: 'Codex reads it with courier_inbox. Tell it "check agentcourier".',
    copilot: 'VS Code shows a notice; one click asks Copilot to read it.'
  };
  const add = {
    claude: ['For all projects, in the terminal and in VS Code. Then open a new session.', 'agentcourier setup'],
    codex: ['In <code>~/.codex/config.toml</code>.', '[mcp_servers.agentcourier]\ncommand = "agentcourier"\nargs = ["mcp"]'],
    copilot: ['In your user <code>mcp.json</code> (Command Palette: MCP: Open User Configuration). Run <code>agentcourier vscode</code> once for message notices.', '{\n  "servers": {\n    "agentcourier": {\n      "type": "stdio",\n      "command": "agentcourier",\n      "args": ["mcp"]\n    }\n  }\n}']
  };
  const set = (k, v) => document.querySelectorAll(`[data-t="${k}"]`).forEach(e => { e.textContent = v; });
  const step = (title, note, code) => `<li><h3>${title}</h3>${note ? `<p>${note}</p>` : ''}<pre><code>${code}</code></pre></li>`;
  function show() {
    const { from: { value: f }, to: { value: t }, where: { value: w } } = form.elements;
    const here = w === 'here', me = `${f}-frontend`, you = `${t}-backend`;
    const addr = here ? you : `${you}@${w}`, back = here ? me : `${me}@${w === 'jana' ? 'max' : 'laptop'}`;
    const ask = `Ask ${w === 'jana' ? "Jana's agent" : w === 'server' ? `my ${tool[t]} on server` : you} which fields GET /orders returns.`;
    set('fromTool', tool[f]); set('toTool', tool[t]); set('fromName', me); set('toName', you); set('addr', addr); set('reply', back); set('ask', ask); set('how', how[t]);
    set('arrive', t === 'claude' ? `← agentcourier: ${back}` : t === 'copilot' ? `agentcourier: new message from ${back}` : `courier_inbox: message from ${back}`);
    set('pair', `${f === t ? `two ${tool[f]} sessions` : `${tool[f]} and ${tool[t]}`} ${here ? 'on one laptop' : w === 'server' ? 'on a laptop and a server' : 'on your machine and a colleague\'s'}`);
    const s = [step(here ? 'Install' : 'Install on both machines', '', 'pip install agentcourier')];
    if (here) [...new Set([f, t])].forEach(x => s.push(step(`Add it to ${tool[x]}`, ...add[x])));
    else {
      // setup adds Claude Code by itself; the other tools need their own entry.
      if (f !== 'claude') s.push(step(`Here, add it to ${tool[f]}`, ...add[f]));
      if (t !== 'claude') s.push(step(`${w === 'server' ? 'On the server' : "On Jana's machine"}, add it to ${tool[t]}`, ...add[t]));
      s.push(w === 'server'
        ? step('On the server', 'Prints a code that works once, for 10 minutes. The address is the one you log in with.', 'agentcourier setup --ssh you@server')
        : step('On Jana\'s machine', 'Prints a code that works once, for 10 minutes. It uses an SSH server you both can log in to. Send the code through a channel you trust.', 'agentcourier setup --via jana@server'));
      s.push(step('Here, paste the code', 'agentcourier opens the SSH tunnel and pairs the machines.', w === 'server'
        ? 'agentcourier setup agentcourier-… --name server'
        : 'agentcourier setup agentcourier-… --name jana --via you@server'));
    }
    s.push(step('Say it', '', ask));
    steps.innerHTML = s.join('');
  }
  form.addEventListener('submit', e => e.preventDefault());
  form.addEventListener('change', () => {
    if (still) return show();
    panes.classList.add('swap');
    setTimeout(() => { show(); panes.classList.remove('swap'); }, 180);
  });
  if (still) { document.querySelectorAll('video').forEach(v => { v.removeAttribute('autoplay'); v.pause(); v.controls = true; }); return; }
  if (!('IntersectionObserver' in window)) return;
  root.classList.add('js');
  const groups = '.say .lead,.say .act,.ask,.pane,.setup h2,.setup .lead,.setup li,.row h2,.row p,.frag,.film h2,.film video,.faq h2,details,.close>*';
  const io = new IntersectionObserver(es => es.forEach(e => { if (e.isIntersecting) { e.target.classList.add('on'); io.unobserve(e.target); } }), { rootMargin: '0px 0px -6% 0px' });
  document.querySelectorAll(groups).forEach(e => {
    const i = [...e.parentNode.children].indexOf(e);
    e.classList.add('in'); e.style.setProperty('--d', `${Math.min(i, 6) * 80}ms`); io.observe(e);
  });
})();
