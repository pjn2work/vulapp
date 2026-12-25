'use strict';
/* NEON CLASH — 2-player Tetris.
   One shared 7-bag sequence: both players draw from the same array with
   independent pointers, so the drop order is identical for both. */

const COLS = 10, ROWS = 20, CELL = 30; // canvas is 300x600
const SHAPES = {
  I: [[0,0,0,0],[1,1,1,1],[0,0,0,0],[0,0,0,0]],
  J: [[1,0,0],[1,1,1],[0,0,0]],
  L: [[0,0,1],[1,1,1],[0,0,0]],
  O: [[1,1],[1,1]],
  S: [[0,1,1],[1,1,0],[0,0,0]],
  T: [[0,1,0],[1,1,1],[0,0,0]],
  Z: [[1,1,0],[0,1,1],[0,0,0]],
};
const COLORS = {
  I:'#00e5ff', J:'#4057ff', L:'#ff9f1c', O:'#ffe600', S:'#2bff5e', T:'#c44dff', Z:'#ff2e63',
  G:'#7dff2e', // garbage (toxic neon)
};
const LINE_POINTS = [0, 100, 300, 500, 800];
const TYPES = Object.keys(SHAPES);

// ---------- shared piece sequence ----------
const sharedSeq = [];
let maxPointer = 0;
function ensureSeq(ahead = 12) {
  while (sharedSeq.length < maxPointer + ahead) {
    const bag = [...TYPES];
    for (let i = bag.length - 1; i > 0; i--) { // Fisher-Yates
      const j = Math.floor(Math.random() * (i + 1));
      [bag[i], bag[j]] = [bag[j], bag[i]];
    }
    sharedSeq.push(...bag);
  }
}

// ---------- audio (synthesised, no assets) ----------
let audioCtx = null, muted = false;
function beep(freq, dur = 0.07, type = 'square', vol = 0.05, when = 0) {
  if (muted) return;
  try {
    audioCtx ??= new (window.AudioContext || window.webkitAudioContext)();
    const t = audioCtx.currentTime + when;
    const o = audioCtx.createOscillator(), g = audioCtx.createGain();
    o.type = type; o.frequency.setValueAtTime(freq, t);
    g.gain.setValueAtTime(vol, t); g.gain.exponentialRampToValueAtTime(0.001, t + dur);
    o.connect(g).connect(audioCtx.destination); o.start(t); o.stop(t + dur);
  } catch { /* audio unavailable */ }
}
const sfx = {
  move: () => beep(220, .04, 'square', .03),
  rotate: () => beep(330, .06, 'triangle', .05),
  lock: () => { beep(140, .08, 'sine', .08); beep(90, .1, 'sine', .06, .03); },
  clear: n => [523, 659, 784, 1047].slice(0, n + 1).forEach((f, i) => beep(f, .12, 'square', .06, i * .06)),
  garbage: () => { beep(110, .25, 'sawtooth', .07); beep(82, .3, 'sawtooth', .07, .12); },
  over: () => [392, 330, 262, 196].forEach((f, i) => beep(f, .25, 'sawtooth', .06, i * .18)),
  start: () => [262, 392, 523, 784].forEach((f, i) => beep(f, .12, 'triangle', .06, i * .08)),
};

// ---------- helpers ----------
const $ = id => document.getElementById(id);
const emptyBoard = () => Array.from({ length: ROWS }, () => Array(COLS).fill(null));
const cloneMatrix = m => m.map(r => [...r]);
function rotateMatrix(m, dir = 1) {
  const n = m.length, out = Array.from({ length: n }, () => Array(n).fill(0));
  for (let y = 0; y < n; y++) for (let x = 0; x < n; x++)
    out[x][dir > 0 ? n - 1 - y : y] = m[y][x];
  return out;
}
function ghostY(p) {
  let y = p.cur.y;
  while (!p.collides(p.cur.matrix, p.cur.x, y + 1)) y++;
  return y;
}
function drawBlock(ctx, x, y, color, size = CELL, glow = true) {
  const px = x * size + 1.5, py = y * size + 1.5, s = size - 3;
  ctx.save();
  if (glow) { ctx.shadowColor = color; ctx.shadowBlur = 12; }
  ctx.fillStyle = color;
  ctx.beginPath(); ctx.roundRect(px, py, s, s, 6); ctx.fill();
  ctx.shadowBlur = 0;
  ctx.fillStyle = 'rgba(255,255,255,.38)';
  ctx.beginPath(); ctx.roundRect(px + 4, py + 3, s - 8, Math.max(4, s * .28), 4); ctx.fill();
  ctx.strokeStyle = 'rgba(255,255,255,.75)'; ctx.lineWidth = 1.4;
  ctx.beginPath(); ctx.roundRect(px, py, s, s, 6); ctx.stroke();
  ctx.restore();
}
function banner(player, text, color) {
  const el = $(`banner${player.id}`); el.textContent = text;
  el.style.textShadow = `0 0 18px ${color}, 0 0 40px ${color}`;
  el.classList.remove('show'); void el.offsetWidth; el.classList.add('show');
}

// ---------- players ----------
class Player {
  constructor(id, accent) {
    this.id = id; this.accent = accent;
    this.canvas = $(`board${id}`); this.ctx = this.canvas.getContext('2d');
    this.nextCanvas = $(`next${id}`); this.nextCtx = this.nextCanvas.getContext('2d');
    this.reset();
  }
  reset() {
    this.board = emptyBoard();
    this.pointer = 0; this.cur = null;
    this.score = 0; this.lines = 0; this.level = 1; this.pieces = 0;
    this.dropTimer = 0; this.lockTimer = 0; this.lockResets = 0;
    this.clearing = null; this.clearTimer = 0; this.pendingGarbage = 0; this.garbageTimer = 0;
    this.recent = []; this.particles = []; this.soft = false; this.dead = false;
    this.combo = 0;
    ensureSeq();
    this.spawn();
  }
  get nextTypes() { ensureSeq(); return sharedSeq.slice(this.pointer, this.pointer + 3); }
  spawn() {
    ensureSeq();
    const type = sharedSeq[this.pointer++];
    maxPointer = Math.max(maxPointer, this.pointer);
    this.cur = { type, matrix: cloneMatrix(SHAPES[type]), x: 3, y: 0 };
    if (type === 'I') this.cur.x = 3; if (type === 'O') this.cur.x = 4;
    this.dropTimer = 0; this.lockTimer = 0; this.lockResets = 0;
    if (this.collides(this.cur.matrix, this.cur.x, this.cur.y)) this.gameOver();
  }
  collides(matrix, x, y) {
    for (let r = 0; r < matrix.length; r++) for (let c = 0; c < matrix.length; c++) {
      if (!matrix[r][c]) continue;
      const bx = x + c, by = y + r;
      if (bx < 0 || bx >= COLS || by >= ROWS || (by >= 0 && this.board[by][bx])) return true;
    }
    return false;
  }
  grounded() { return this.collides(this.cur.matrix, this.cur.x, this.cur.y + 1); }
  tryMove(dx) {
    if (this.dead || this.clearing) return false;
    if (!this.collides(this.cur.matrix, this.cur.x + dx, this.cur.y)) {
      this.cur.x += dx; sfx.move(); this.bumpLock(); return true;
    }
    return false;
  }
  tryRotate() {
    if (this.dead || this.clearing) return;
    const rot = rotateMatrix(this.cur.matrix);
    for (const kick of [0, -1, 1, -2, 2]) { // simple wall kicks
      if (!this.collides(rot, this.cur.x + kick, this.cur.y)) {
        this.cur.matrix = rot; this.cur.x += kick; sfx.rotate(); this.bumpLock(); return;
      }
    }
  }
  bumpLock() { if (this.grounded()) { this.lockTimer = 0; if (++this.lockResets > 15) this.lockResets = 15; } }
  hardDrop() {
    if (this.dead || this.clearing || !this.cur) return;
    const gy = ghostY(this);
    this.score += 2 * (gy - this.cur.y);
    this.cur.y = gy; this.lockPiece();
  }
  lockPiece() {
    const { matrix, x, y, type } = this.cur;
    for (let r = 0; r < matrix.length; r++) for (let c = 0; c < matrix.length; c++)
      if (matrix[r][c] && y + r >= 0) this.board[y + r][x + c] = type;
    this.pieces++;
    this.recent.push(performance.now());
    if (this.recent.length > 10) this.recent.shift();
    this.burst(x, y, type);
    sfx.lock();
    const full = [];
    this.board.forEach((row, i) => { if (row.every(Boolean)) full.push(i); });
    if (full.length) {
      this.clearing = full; this.clearTimer = 0.18; // flash, then remove
      this.combo = this.combo + 1;
      this.score += LINE_POINTS[full.length] * this.level + (this.combo > 1 ? 50 * (this.combo - 1) : 0);
      sfx.clear(full.length);
    } else {
      this.combo = 0;
      this.cur = null; this.spawn();
    }
  }
  resolveClear() {
    const n = this.clearing.length;
    this.board = this.board.filter((_, i) => !this.clearing.includes(i));
    while (this.board.length < ROWS) this.board.unshift(Array(COLS).fill(null));
    this.lines += n; this.level = Math.floor(this.lines / 10) + 1;
    this.clearing = null;
    const rival = other(this);
    if (!rival.dead) {
      rival.pendingGarbage += n; rival.garbageTimer = 0.7; // brief warning, then it lands
      const el = $(`incoming${rival.id}`);
      el.textContent = `⚠ +${n} GARBAGE INCOMING`; el.classList.remove('show');
      void el.offsetWidth; el.classList.add('show');
      setTimeout(() => el.classList.remove('show'), 1400);
      sfx.garbage();
    }
    banner(this, n === 4 ? '💥 TETRIS!' : `+${n} LINE${n > 1 ? 'S' : ''}`, this.accent);
    this.cur = null; this.spawn();
  }
  applyGarbage() {
    const n = this.pendingGarbage; this.pendingGarbage = 0; this.garbageTimer = 0;
    if (n >= ROWS || this.board.slice(0, n).some(r => r.some(Boolean))) return this.gameOver();
    this.board.splice(0, n);
    for (let i = 0; i < n; i++) {
      const hole = Math.floor(Math.random() * COLS);
      this.board.push(Array.from({ length: COLS }, (_, c) => (c === hole ? null : 'G')));
    }
    const wrap = $(`player${this.id}`); wrap.querySelector('.board-wrap').classList.remove('shake');
    void wrap.offsetWidth; wrap.querySelector('.board-wrap').classList.add('shake');
    banner(this, `🗑 +${n} GARBAGE`, '#7dff2e');
    if (this.cur) this.cur.y -= n; // keep falling piece in sync with the shift
  }
  gameOver() {
    if (this.dead || ended) return;
    this.dead = true; this.cur = null; sfx.over();
    ended = true; // first death decides: freeze both boards immediately
    const winner = other(this);
    banner(this, '💀 GAME OVER', '#ff3355');
    showEndBar(winner);
    updateStats();
  }
  burst(x, y, type) {
    const color = COLORS[type];
    for (let i = 0; i < 18; i++)
      this.particles.push({ x: (x + 2) * CELL, y: (y + 1) * CELL, vx: (Math.random() - .5) * 260,
        vy: -Math.random() * 240 - 40, life: .6 + Math.random() * .4, color, size: 2 + Math.random() * 4 });
  }
  gravityMs() { return Math.max(70, 800 * Math.pow(0.85, this.level - 1)); }
  update(dt) {
    this.particles = this.particles.filter(p => (p.life -= dt) > 0);
    for (const p of this.particles) { p.x += p.vx * dt; p.y += p.vy * dt; p.vy += 700 * dt; }
    if (this.dead || !this.cur) return;
    if (this.pendingGarbage > 0 && (this.garbageTimer -= dt) <= 0) this.applyGarbage();
    if (this.clearing) {
      if ((this.clearTimer -= dt) <= 0) this.resolveClear();
      return;
    }
    const speed = this.soft ? 45 : this.gravityMs();
    this.dropTimer += dt * 1000;
    while (this.dropTimer >= speed) {
      this.dropTimer -= speed;
      if (!this.collides(this.cur.matrix, this.cur.x, this.cur.y + 1)) {
        this.cur.y++; this.lockTimer = 0;
        if (this.soft) this.score += 1;
      } else {
        this.dropTimer = 0; this.lockTimer += speed;
        if (this.lockTimer >= 400) { this.lockPiece(); return; }
        break;
      }
    }
    if (this.grounded()) this.lockTimer += dt * 1000;
    if (this.grounded() && this.lockTimer >= 400) this.lockPiece();
  }
  draw() {
    const ctx = this.ctx;
    ctx.clearRect(0, 0, 300, 600);
    ctx.fillStyle = '#070512'; ctx.fillRect(0, 0, 300, 600);
    ctx.strokeStyle = 'rgba(90,140,220,.12)'; ctx.lineWidth = 1;
    for (let x = 1; x < COLS; x++) { ctx.beginPath(); ctx.moveTo(x * CELL, 0); ctx.lineTo(x * CELL, 600); ctx.stroke(); }
    for (let y = 1; y < ROWS; y++) { ctx.beginPath(); ctx.moveTo(0, y * CELL); ctx.lineTo(300, y * CELL); ctx.stroke(); }
    // danger glow when stack nears top
    if (this.board.slice(0, 5).some(r => r.some(Boolean))) {
      ctx.fillStyle = 'rgba(255,40,80,.10)'; ctx.fillRect(0, 0, 300, 150);
    }
    for (let y = 0; y < ROWS; y++) for (let x = 0; x < COLS; x++) {
      const t = this.board[y][x];
      if (!t) continue;
      const clearing = this.clearing?.includes(y);
      ctx.globalAlpha = clearing ? (0.4 + 0.6 * Math.abs(Math.sin(performance.now() / 40))) : 1;
      drawBlock(ctx, x, y, COLORS[t], CELL, !clearing);
      if (clearing) { ctx.fillStyle = 'rgba(255,255,255,.5)'; ctx.fillRect(x * CELL, y * CELL, CELL, CELL); }
    }
    ctx.globalAlpha = 1;
    if (this.cur && !this.clearing) {
      const gy = ghostY(this);
      if (gy !== this.cur.y) {
        ctx.save(); ctx.globalAlpha = .28;
        this.cur.matrix.forEach((row, r) => row.forEach((v, c) =>
          v && drawBlock(ctx, this.cur.x + c, gy + r, COLORS[this.cur.type], CELL, false)));
        ctx.restore();
      }
      const drop = (this.dropTimer / (this.soft ? 45 : this.gravityMs())) % 1 * 3; // smooth fall
      this.cur.matrix.forEach((row, r) => row.forEach((v, c) =>
        v && drawBlock(ctx, this.cur.x + c, this.cur.y + r + drop / CELL, COLORS[this.cur.type])));
    }
    for (const p of this.particles) {
      ctx.save(); ctx.globalAlpha = Math.max(0, p.life); ctx.fillStyle = p.color;
      ctx.shadowColor = p.color; ctx.shadowBlur = 10;
      ctx.fillRect(p.x - p.size / 2, p.y - p.size / 2, p.size, p.size); ctx.restore();
    }
    if (this.dead) {
      ctx.fillStyle = 'rgba(255,30,70,.14)'; ctx.fillRect(0, 0, 300, 600);
    }
    this.drawNext();
  }
  drawNext() {
    const ctx = this.nextCtx, W = 180, H = 220;
    ctx.clearRect(0, 0, W, H); ctx.fillStyle = '#070512'; ctx.fillRect(0, 0, W, H);
    this.nextTypes.forEach((type, idx) => {
      const m = SHAPES[type], size = idx === 0 ? 26 : 18;
      const bw = m[0].length * size, bh = m.length * size;
      const ox = (W - bw) / 2, oy = idx * (H / 3) + (H / 3 - bh) / 2 + 4;
      ctx.globalAlpha = idx === 0 ? 1 : .55;
      m.forEach((row, r) => row.forEach((v, c) => {
        if (v) drawBlock(ctx, ox / size + c, oy / size + r, COLORS[type], size);
      }));
      ctx.globalAlpha = 1;
    });
  }
}

const players = [new Player(1, '#00e5ff'), new Player(2, '#ff2ec4')];
const other = p => players[p.id === 1 ? 1 : 0];

// ---------- stats ----------
function paceOf(p) {
  if (p.recent.length < 2) return null;
  const span = (p.recent[p.recent.length - 1] - p.recent[0]) / 1000; // seconds over last ≤10 pieces
  return span > 0 ? (p.recent.length - 1) / span * 60 : 0; // pieces per minute
}
function updateStats() {
  for (const p of players) {
    $(`s${p.id}`).textContent = p.score.toLocaleString();
    $(`l${p.id}`).textContent = p.lines;
    $(`v${p.id}`).textContent = p.level;
    $(`pc${p.id}`).textContent = p.pieces;
    const pace = paceOf(p);
    $(`pace${p.id}`).textContent = pace == null ? '— pcs/min' : `${pace.toFixed(2)} pcs/min`;
    const bar = $(`paceBar${p.id}`); bar.innerHTML = '';
    p.recent.slice(-10).forEach((t, i, arr) => {
      const gap = i ? t - arr[i - 1] : 400; // ms between pieces; faster = taller
      const el = document.createElement('i');
      el.style.height = `${Math.min(22, Math.max(3, 16000 / Math.max(1, gap)))}px`;
      bar.appendChild(el);
    });
  }
}

// ---------- state / loop ----------
let running = false, paused = false, ended = false, lastT = 0, statTimer = 0;
function showOverlay(title, text) {
  $('ovTitle').innerHTML = title; $('ovText').textContent = text;
  $('btnStart').textContent = running ? '↻ PLAY AGAIN  [SPACE]' : '▶ START — GO FULLSCREEN  [SPACE]';
  $('overlay').classList.remove('hidden');
}
function hideOverlay() { $('overlay').classList.add('hidden'); }
function showEndBar(winner) {
  const el = $('endBar');
  el.textContent = `🏆 PLAYER ${winner.id} WINS!  ·  Press SPACE to play again`;
  el.classList.add('show');
  hideOverlay();
}
function hideEndBar() { $('endBar').classList.remove('show'); }
function startGame() {
  ended = false;
  sharedSeq.length = 0; maxPointer = 0; // fresh shared sequence for both players
  players.forEach(p => p.reset());
  running = true; paused = false; hideOverlay(); hideEndBar(); sfx.start();
  document.documentElement.requestFullscreen?.().catch(() => {});
}
$('btnStart').addEventListener('click', startGame);
$('endBar').addEventListener('click', startGame);
$('btnRestart').addEventListener('click', () => { if (!running) { startGame(); return; } startGame(); });
function togglePause() {
  if (!running || ended) return;
  paused = !paused;
  if (paused) showOverlay('⏸ PAUSED', 'Take a breath. The neon waits for no one…');
  else hideOverlay();
}
$('btnPause').addEventListener('click', togglePause);
$('btnSound').addEventListener('click', e => { muted = !muted; e.currentTarget.textContent = muted ? '🔇 MUTED' : '🔊 SOUND'; });
$('btnFullscreen').addEventListener('click', () =>
  document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen().catch(() => {}));

function frame(t) {
  requestAnimationFrame(frame);
  const dt = Math.min(0.05, (t - lastT) / 1000 || 0); lastT = t;
  drawBackground(t);
  if (running && !paused && !ended) {
    for (const p of players) p.update(dt);
    if ((statTimer -= dt) <= 0) { statTimer = 0.15; updateStats(); }
  }
  for (const p of players) p.draw();
}
requestAnimationFrame(frame);

// ---------- input ----------
const KEYS = {
  KeyA: [1, 'left'], KeyD: [1, 'right'], KeyW: [1, 'rotate'], KeyS: [1, 'soft'], KeyQ: [1, 'hard'],
  ArrowLeft: [2, 'left'], ArrowRight: [2, 'right'], ArrowUp: [2, 'rotate'], ArrowDown: [2, 'soft'], Enter: [2, 'hard'],
};
function act(id, action) {
  if (!running || paused || ended) return;
  const p = players[id - 1];
  if (action === 'left') p.tryMove(-1);
  else if (action === 'right') p.tryMove(1);
  else if (action === 'rotate') p.tryRotate();
  else if (action === 'hard') p.hardDrop();
  else if (action === 'soft') p.soft = true;
}
addEventListener('keydown', e => {
  if (['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown', 'Space'].includes(e.code)) e.preventDefault();
  if (e.code === 'Space' && !e.repeat && ($('endBar').classList.contains('show') || (!paused && !$('overlay').classList.contains('hidden')))) startGame(); // start / play again without a mouse
  else if (KEYS[e.code]) { if (!e.repeat) act(...KEYS[e.code]); }
  else if (e.code === 'KeyP' || e.code === 'Escape') { if (e.code === 'Escape' && document.fullscreenElement) document.exitFullscreen(); else if (e.code === 'KeyP') togglePause(); }
  else if (e.code === 'KeyR' && running) startGame();
  else if (e.code === 'KeyF') $('btnFullscreen').click();
  else if (e.code === 'KeyM') $('btnSound').click();
});
addEventListener('keyup', e => {
  if (KEYS[e.code] && KEYS[e.code][1] === 'soft') players[KEYS[e.code][0] - 1].soft = false;
});
document.querySelectorAll('.touch-cluster button').forEach(btn => {
  const id = +btn.closest('.touch-cluster').dataset.player, action = btn.dataset.action;
  btn.addEventListener('pointerdown', e => { e.preventDefault(); act(id, action); });
  btn.addEventListener('pointerup', () => { if (action === 'soft') players[id - 1].soft = false; });
  btn.addEventListener('pointerleave', () => { if (action === 'soft') players[id - 1].soft = false; });
});

// ---------- animated synthwave background ----------
const bg = $('bg'), bctx = bg.getContext('2d');
let stars = Array.from({ length: 120 }, () => ({ x: Math.random(), y: Math.random(), s: Math.random() * 1.6 + .4, tw: Math.random() * 6 }));
function drawBackground(t) {
  if (bg.width !== innerWidth) { bg.width = innerWidth; bg.height = innerHeight; }
  const g = bctx.createLinearGradient(0, 0, 0, bg.height);
  g.addColorStop(0, '#05030f'); g.addColorStop(.55, '#0b0630'); g.addColorStop(1, '#1a0433');
  bctx.fillStyle = g; bctx.fillRect(0, 0, bg.width, bg.height);
  for (const s of stars) {
    bctx.globalAlpha = .3 + .7 * Math.abs(Math.sin(t / 900 + s.tw));
    bctx.fillStyle = '#aee6ff'; bctx.fillRect(s.x * bg.width, s.y * bg.height, s.s, s.s);
  }
  bctx.globalAlpha = 1;
  // horizon grid
  const horizon = bg.height * .78, step = 46;
  bctx.strokeStyle = 'rgba(255,46,196,.28)'; bctx.lineWidth = 1;
  for (let x = -bg.width; x < bg.width * 2; x += step) {
    bctx.beginPath(); bctx.moveTo(bg.width / 2 + x * .12, horizon);
    bctx.lineTo(bg.width / 2 + x * 1.6, bg.height); bctx.stroke();
  }
  const off = (t / 28) % step;
  for (let y = horizon; y < bg.height; y += step) {
    const a = .08 + .3 * ((y - horizon) / (bg.height - horizon));
    bctx.strokeStyle = `rgba(0,229,255,${a})`;
    bctx.beginPath(); bctx.moveTo(0, y + off * ((y - horizon) / bg.height));
    bctx.lineTo(bg.width, y + off * ((y - horizon) / bg.height)); bctx.stroke();
  }
  bctx.fillStyle = 'rgba(255,231,76,.5)';
  bctx.beginPath(); bctx.arc(bg.width / 2, horizon - 46, 34, 0, 7); bctx.fill();
}
updateStats();
if (new URLSearchParams(location.search).has('autostart')) startGame();
