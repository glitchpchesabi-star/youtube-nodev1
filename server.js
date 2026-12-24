const express = require("express");
const http = require("http");
const { Server } = require("socket.io");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const PORT = 3000;
const SEVEN_DAYS_MS = 7 * 24 * 60 * 60 * 1000;

const DATA_DIR = path.join(__dirname, "data");
const UPLOADS_DIR = path.join(__dirname, "uploads");
const DB_FILE = path.join(DATA_DIR, "db.json");

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(UPLOADS_DIR)) fs.mkdirSync(UPLOADS_DIR, { recursive: true });

function hashPassword(pw) {
  return crypto.createHash("sha256").update(String(pw)).digest("hex");
}

function initDB() {
  if (!fs.existsSync(DB_FILE)) {
    const initial = {
      users: [
        {
          id: "usr_admin",
          username: "admin",
          passwordHash: hashPassword("admin123"),
          avatar: "",
          banner: "",
          bio: "Sistem Yöneticisi",
          role: "admin",
          subscriptions: [],
          history: [],
          watchLater: [],
          playlists: [{ id: "pl_default", name: "Favorilerim", videoIds: [] }],
          notifications: [],
          createdAt: Date.now(),
          lastUsernameChange: 0
        }
      ],
      videos: []
    };
    fs.writeFileSync(DB_FILE, JSON.stringify(initial, null, 2), "utf8");
  }
}

initDB();

function readDB() {
  try {
    return JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  } catch {
    return { users: [], videos: [] };
  }
}

function writeDB(db) {
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2), "utf8");
}

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, UPLOADS_DIR),
  filename: (_req, file, cb) => {
    const ext = path.extname(file.originalname) || "";
    cb(null, `${Date.now()}_${crypto.randomBytes(4).toString("hex")}${ext}`);
  }
});

const upload = multer({ storage });

app.use(express.json({ limit: "25mb" }));
app.use("/uploads", express.static(UPLOADS_DIR));
app.use(express.static(path.join(__dirname, "public")));

/* =========================================================
   YARDIMCI FONKSİYONLAR
   ========================================================= */
function sanitizeUser(u) {
  if (!u) return null;
  const { passwordHash, ...safe } = u;
  return safe;
}

function pushNotification(db, targetUserId, text, videoId = null) {
  const target = db.users.find((u) => u.id === targetUserId);
  if (!target) return;
  target.notifications = target.notifications || [];
  const notif = {
    id: "ntf_" + Date.now() + "_" + Math.random().toString(36).slice(2, 6),
    text,
    videoId,
    read: false,
    createdAt: Date.now()
  };
  target.notifications.unshift(notif);
  target.notifications = target.notifications.slice(0, 40);
  io.to(`user:${targetUserId}`).emit("notification:new", notif);
}

function broadcastStateSync() {
  io.emit("state:updated");
}

/* =========================================================
   AUTH & KULLANICI UÇ NOKTALARI
   ========================================================= */
app.get("/api/bootstrap", (req, res) => {
  const db = readDB();
  const userId = req.headers["x-user-id"];
  const currentUser = db.users.find((u) => u.id === userId) || null;
  const publicUsers = db.users.map((u) => ({
    id: u.id,
    username: u.username,
    avatar: u.avatar,
    banner: u.banner,
    bio: u.bio,
    role: u.role,
    subscriberCount: db.users.filter((sub) => (sub.subscriptions || []).includes(u.id)).length
  }));

  res.json({
    currentUser: sanitizeUser(currentUser),
    users: publicUsers,
    videos: db.videos
  });
});

app.post("/api/auth/register", (req, res) => {
  const { username, password, avatar, banner, bio } = req.body;
  const cleanName = String(username || "").trim();

  if (!cleanName || cleanName.length > 10) {
    return res.status(400).json({ error: "Kullanıcı adı 1 ile 10 karakter arasında olmalıdır." });
  }
  if (!/^[a-zA-Z0-9_çğıöşüÇĞİÖŞÜ]+$/.test(cleanName)) {
    return res.status(400).json({ error: "Kullanıcı adı yalnızca harf, rakam ve alt çizgi (_) içerebilir." });
  }
  if (!password || String(password).length < 3) {
    return res.status(400).json({ error: "Şifre en az 3 karakter olmalıdır." });
  }

  const db = readDB();
  if (db.users.some((u) => u.username.toLowerCase() === cleanName.toLowerCase())) {
    return res.status(400).json({ error: "Bu kullanıcı adı zaten alınmış." });
  }

  const newUser = {
    id: "usr_" + Date.now(),
    username: cleanName,
    passwordHash: hashPassword(password),
    avatar: avatar || "",
    banner: banner || "",
    bio: String(bio || "").trim().slice(0, 160),
    role: "user",
    subscriptions: [],
    history: [],
    watchLater: [],
    playlists: [{ id: "pl_" + Date.now(), name: "Favorilerim", videoIds: [] }],
    notifications: [],
    createdAt: Date.now(),
    lastUsernameChange: Date.now()
  };

  db.users.push(newUser);
  writeDB(db);
  broadcastStateSync();
  res.json({ user: sanitizeUser(newUser) });
});

app.post("/api/auth/login", (req, res) => {
  const { username, password } = req.body;
  const db = readDB();
  const matched = db.users.find(
    (u) =>
      u.username.toLowerCase() === String(username || "").trim().toLowerCase() &&
      u.passwordHash === hashPassword(password)
  );

  if (!matched) {
    return res.status(401).json({ error: "Kullanıcı adı veya şifre hatalı." });
  }

  res.json({ user: sanitizeUser(matched) });
});

app.put("/api/users/profile", (req, res) => {
  const userId = req.headers["x-user-id"];
  const { username, bio, avatar, banner } = req.body;
  const db = readDB();
  const idx = db.users.findIndex((u) => u.id === userId);
  if (idx === -1) return res.status(401).json({ error: "Oturum bulunamadı." });

  const user = db.users[idx];
  const cleanName = String(username || "").trim();

  if (cleanName !== user.username) {
    const elapsed = Date.now() - (user.lastUsernameChange || 0);
    if (elapsed < SEVEN_DAYS_MS && user.role !== "admin") {
      return res.status(400).json({ error: "Kullanıcı adını 7 günde yalnızca 1 kez değiştirebilirsin." });
    }
    if (!cleanName || cleanName.length > 10) {
      return res.status(400).json({ error: "Kullanıcı adı 1-10 karakter olmalıdır." });
    }
    if (!/^[a-zA-Z0-9_çğıöşüÇĞİÖŞÜ]+$/.test(cleanName)) {
      return res.status(400).json({ error: "Geçersiz karakter kullandınız." });
    }
    if (db.users.some((u) => u.id !== user.id && u.username.toLowerCase() === cleanName.toLowerCase())) {
      return res.status(400).json({ error: "Bu kullanıcı adı zaten alınmış." });
    }
    user.username = cleanName;
    user.lastUsernameChange = Date.now();
  }

  user.bio = String(bio || "").trim().slice(0, 160);
  if (avatar !== undefined) user.avatar = avatar;
  if (banner !== undefined) user.banner = banner;

  writeDB(db);
  broadcastStateSync();
  res.json({ user: sanitizeUser(user) });
});

app.post("/api/users/notifications/read", (req, res) => {
  const userId = req.headers["x-user-id"];
  const db = readDB();
  const user = db.users.find((u) => u.id === userId);
  if (!user) return res.status(401).json({ error: "Oturum yok." });
  (user.notifications || []).forEach((n) => (n.read = true));
  writeDB(db);
  res.json({ ok: true });
});

/* =========================================================
   VİDEO YÜKLEME VE ETKİLEŞİM UÇ NOKTALARI
   ========================================================= */
app.post(
  "/api/videos",
  upload.fields([
    { name: "videoFile", maxCount: 1 },
    { name: "thumbFile", maxCount: 1 }
  ]),
  (req, res) => {
    const userId = req.headers["x-user-id"];
    const db = readDB();
    const user = db.users.find((u) => u.id === userId);
    if (!user) return res.status(401).json({ error: "Giriş yapmalısınız." });

    const { title, description, videoUrl } = req.body;
    const cleanTitle = String(title || "").trim();
    if (!cleanTitle) return res.status(400).json({ error: "Video başlığı zorunludur." });

    const videoFile = req.files?.videoFile?.[0];
    const thumbFile = req.files?.thumbFile?.[0];

    const finalVideoUrl = videoFile ? `/uploads/${videoFile.filename}` : String(videoUrl || "").trim();
    if (!finalVideoUrl) {
      return res.status(400).json({ error: "Video dosyası veya bağlantısı seçmelisiniz." });
    }

    const finalThumbUrl = thumbFile ? `/uploads/${thumbFile.filename}` : "";

    const newVideo = {
      id: "vid_" + Date.now(),
      authorId: user.id,
      title: cleanTitle,
      description: String(description || "").trim(),
      videoUrl: finalVideoUrl,
      thumbnail: finalThumbUrl,
      views: 0,
      likes: [],
      dislikes: [],
      comments: [],
      createdAt: Date.now()
    };

    db.videos.unshift(newVideo);

    // Abonelere bildirim gönder
    db.users.forEach((subscriber) => {
      if ((subscriber.subscriptions || []).includes(user.id)) {
        pushNotification(db, subscriber.id, `${user.username} yeni bir video yükledi: "${cleanTitle}"`, newVideo.id);
      }
    });

    writeDB(db);
    io.emit("video:created", newVideo);
    res.json({ video: newVideo });
  }
);

app.post("/api/videos/:id/view", (req, res) => {
  const userId = req.headers["x-user-id"];
  const db = readDB();
  const video = db.videos.find((v) => v.id === req.params.id);
  if (!video) return res.status(404).json({ error: "Video bulunamadı." });

  video.views = (video.views || 0) + 1;

  if (userId) {
    const user = db.users.find((u) => u.id === userId);
    if (user) {
      user.history = [video.id, ...(user.history || []).filter((id) => id !== video.id)].slice(0, 50);
    }
  }

  writeDB(db);
  io.emit("video:updated", video);
  res.json({ video });
});

app.post("/api/videos/:id/react", (req, res) => {
  const userId = req.headers["x-user-id"];
  const { type } = req.body; // "like" | "dislike"
  const db = readDB();
  const user = db.users.find((u) => u.id === userId);
  const video = db.videos.find((v) => v.id === req.params.id);
  if (!user || !video) return res.status(400).json({ error: "Geçersiz istek." });

  video.likes = video.likes || [];
  video.dislikes = video.dislikes || [];

  if (type === "like") {
    video.dislikes = video.dislikes.filter((id) => id !== user.id);
    if (video.likes.includes(user.id)) {
      video.likes = video.likes.filter((id) => id !== user.id);
    } else {
      video.likes.push(user.id);
      if (video.authorId !== user.id) {
        pushNotification(db, video.authorId, `${user.username} videonu beğendi: "${video.title}"`, video.id);
      }
    }
  } else if (type === "dislike") {
    video.likes = video.likes.filter((id) => id !== user.id);
    if (video.dislikes.includes(user.id)) {
      video.dislikes = video.dislikes.filter((id) => id !== user.id);
    } else {
      video.dislikes.push(user.id);
    }
  }

  writeDB(db);
  io.emit("video:updated", video);
  res.json({ video });
});

app.post("/api/channels/:authorId/subscribe", (req, res) => {
  const userId = req.headers["x-user-id"];
  const { authorId } = req.params;
  const db = readDB();
  const user = db.users.find((u) => u.id === userId);
  const author = db.users.find((u) => u.id === authorId);
  if (!user || !author || user.id === author.id) {
    return res.status(400).json({ error: "Abone olunamadı." });
  }

  user.subscriptions = user.subscriptions || [];
  if (user.subscriptions.includes(authorId)) {
    user.subscriptions = user.subscriptions.filter((id) => id !== authorId);
  } else {
    user.subscriptions.push(authorId);
    pushNotification(db, authorId, `${user.username} kanalına abone oldu!`);
  }

  writeDB(db);
  broadcastStateSync();
  res.json({ subscriptions: user.subscriptions });
});

/* Yorum, Yanıt ve Yorum Beğenme */
app.post("/api/videos/:id/comments", (req, res) => {
  const userId = req.headers["x-user-id"];
  const { text, parentId } = req.body;
  const db = readDB();
  const user = db.users.find((u) => u.id === userId);
  const video = db.videos.find((v) => v.id === req.params.id);
  if (!user || !video || !String(text || "").trim()) {
    return res.status(400).json({ error: "Yorum gönderilemedi." });
  }

  video.comments = video.comments || [];
  const newComment = {
    id: "cmt_" + Date.now() + "_" + Math.random().toString(36).slice(2, 5),
    userId: user.id,
    parentId: parentId || null,
    text: String(text).trim().slice(0, 500),
    likes: [],
    createdAt: Date.now()
  };

  video.comments.unshift(newComment);

  if (video.authorId !== user.id) {
    pushNotification(db, video.authorId, `${user.username} videona yorum yaptı: "${newComment.text.slice(0, 40)}"`, video.id);
  }

  writeDB(db);
  io.emit("video:updated", video);
  res.json({ video });
});

app.post("/api/videos/:id/comments/:commentId/like", (req, res) => {
  const userId = req.headers["x-user-id"];
  const db = readDB();
  const video = db.videos.find((v) => v.id === req.params.id);
  if (!video || !userId) return res.status(400).json({ error: "Hata" });

  const cmt = (video.comments || []).find((c) => c.id === req.params.commentId);
  if (!cmt) return res.status(404).json({ error: "Yorum yok" });

  cmt.likes = cmt.likes || [];
  if (cmt.likes.includes(userId)) {
    cmt.likes = cmt.likes.filter((id) => id !== userId);
  } else {
    cmt.likes.push(userId);
  }

  writeDB(db);
  io.emit("video:updated", video);
  res.json({ video });
});

app.delete("/api/videos/:id/comments/:commentId", (req, res) => {
  const userId = req.headers["x-user-id"];
  const db = readDB();
  const user = db.users.find((u) => u.id === userId);
  const video = db.videos.find((v) => v.id === req.params.id);
  if (!user || !video) return res.status(400).json({ error: "Yetkisiz" });

  video.comments = (video.comments || []).filter(
    (c) => c.id !== req.params.commentId && c.parentId !== req.params.commentId
  );

  writeDB(db);
  io.emit("video:updated", video);
  res.json({ video });
});

/* Oynatma Listesi ve Daha Sonra İzle */
app.post("/api/users/playlist-toggle", (req, res) => {
  const userId = req.headers["x-user-id"];
  const { videoId, target } = req.body; // target: "watchLater" | "playlist"
  const db = readDB();
  const user = db.users.find((u) => u.id === userId);
  if (!user) return res.status(401).json({ error: "Giriş yapın" });

  if (target === "watchLater") {
    user.watchLater = user.watchLater || [];
    if (user.watchLater.includes(videoId)) {
      user.watchLater = user.watchLater.filter((id) => id !== videoId);
    } else {
      user.watchLater.push(videoId);
    }
  } else {
    user.playlists = user.playlists || [{ id: "pl_default", name: "Favorilerim", videoIds: [] }];
    const pl = user.playlists[0];
    if (pl.videoIds.includes(videoId)) {
      pl.videoIds = pl.videoIds.filter((id) => id !== videoId);
    } else {
      pl.videoIds.push(videoId);
    }
  }

  writeDB(db);
  res.json({ user: sanitizeUser(user) });
});

/* =========================================================
   ADMIN PANELİ UÇ NOKTALARI
   ========================================================= */
function requireAdmin(req, res, next) {
  const userId = req.headers["x-user-id"];
  const db = readDB();
  const user = db.users.find((u) => u.id === userId);
  if (!user || user.role !== "admin") {
    return res.status(403).json({ error: "Bu işlem için Admin yetkisi gereklidir." });
  }
  req.db = db;
  next();
}

app.get("/api/admin/overview", requireAdmin, (req, res) => {
  res.json({
    users: req.db.users.map(sanitizeUser),
    videos: req.db.videos
  });
});

app.post("/api/admin/users/:targetId/reset-cooldown", requireAdmin, (req, res) => {
  const target = req.db.users.find((u) => u.id === req.params.targetId);
  if (!target) return res.status(404).json({ error: "Kullanıcı bulunamadı." });
  target.lastUsernameChange = 0;
  writeDB(req.db);
  broadcastStateSync();
  res.json({ ok: true });
});

app.delete("/api/admin/users/:targetId", requireAdmin, (req, res) => {
  const { targetId } = req.params;
  if (targetId === "usr_admin") {
    return res.status(400).json({ error: "Ana admin hesabı silinemez." });
  }
  req.db.users = req.db.users.filter((u) => u.id !== targetId);
  req.db.videos = req.db.videos.filter((v) => v.authorId !== targetId);
  writeDB(req.db);
  broadcastStateSync();
  res.json({ ok: true });
});

app.delete("/api/admin/videos/:videoId", requireAdmin, (req, res) => {
  req.db.videos = req.db.videos.filter((v) => v.id !== req.params.videoId);
  writeDB(req.db);
  io.emit("video:deleted", req.params.videoId);
  res.json({ ok: true });
});

/* =========================================================
   SOCKET.IO CANLI BAĞLANTI
   ========================================================= */
io.on("connection", (socket) => {
  socket.on("auth:join", (userId) => {
    if (userId) socket.join(`user:${userId}`);
  });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`YouTube Multiplayer sunucusu çalışıyor: http://localhost:${PORT}`);
});