const crypto = require('node:crypto');
const session = require('express-session');
const rateLimit = require('express-rate-limit');

const origins = new Set([3000, 4000, Number(process.env.PORT || 4000)].flatMap(port =>
  ['127.0.0.1', 'localhost'].map(host => `http://${host}:${port}`)));
const allowed = origin => !origin || origins.has(origin);

function checkKey(key) {
  if (typeof key !== 'string') return null;
  for (const role of ['admin','viewer']) {
    const token = process.env[role.toUpperCase() + '_KEY'];
    if (token?.length >= 32 && Buffer.byteLength(key) === Buffer.byteLength(token)
        && crypto.timingSafeEqual(Buffer.from(key), Buffer.from(token))) return role;
  }
  return null;
}

function protect(app, io) {
  const sessions = session({
    secret: crypto.randomBytes(48).toString('hex'), name: 'axiom.sid',
    resave: false, saveUninitialized: false, cookie: {httpOnly:true, sameSite:'strict', maxAge: 8*3600*1000},
  });
  app.use(sessions);
  io.engine.use(sessions);
  io.use((socket,next) => {
    const user = socket.request.session;
    if (!allowed(socket.handshake.headers.origin) || !user?.role) return next(new Error('Sign in required'));
    socket.join(user.id);
    const timer = setTimeout(() => socket.disconnect(true), Math.max(0, user.cookie.maxAge));
    socket.once('disconnect', () => clearTimeout(timer));
    next();
  });

  app.use((req,res,next) => {
    if (req.method !== 'GET' || req.path.startsWith('/api') || req.path.startsWith('/ai')) {
      res.set('Cache-Control','no-store');
      res.on('finish', () => {
        if (req.method !== 'GET' || res.statusCode >= 400)
          console.info(JSON.stringify({at:new Date().toISOString(), role:req.actor || req.session?.role || 'anonymous',
            method:req.method, route: req.route?.path || 'protected', status:res.statusCode}));
      });
    }
    if (!allowed(req.headers.origin)) return res.sendStatus(403);
    next();
  });
  app.post('/api/session',rateLimit({windowMs:60000,max:20}), (req,res) => {
    const role = checkKey(req.body?.key);
    if (!role) return res.sendStatus(401);
    req.session.regenerate(err => {
      if (err) return res.sendStatus(500);
      req.session.role = role;
      res.json({role});
    });
  });
  app.delete('/api/session',(req,res) => {
    io.in(req.session.id).disconnectSockets(true);
    req.session.destroy(() => res.clearCookie('axiom.sid').sendStatus(204));
  });
  app.use(['/api','/ai'],(req,res,next) => {
    req.actor = req.session.role;
    if (!req.actor) return res.sendStatus(401);
    if (req.method !== 'GET' && req.actor !== 'admin') return res.sendStatus(403);
    next();
  });
  app.get('/api/session', (req,res) => res.json({role:req.actor}));
}

module.exports = { protect, allowed, checkKey };
