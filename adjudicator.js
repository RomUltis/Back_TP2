require('dotenv').config();
const express = require('express');
const mysql = require('mysql');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const app = express();
app.use(express.json());
app.use(cors());

const SECRET_KEY = process.env.JWT_SECRET;

console.log("NodeJS démarre avec le host : ", process.env.HOST);

const db = mysql.createConnection({
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASS,
    database: process.env.DB_NAME
});

db.connect(err => {
    if (err) {
        console.error("Erreur de connexion MySQL:", err);
        process.exit(1);
    }
    console.log("Connecté à MySQL");
});

app.post('/register', (req, res) => {
    const { username, password } = req.body;
    if (!username || !password) 
        return res.status(400).json({ success: false, message: "Données manquantes" });

    const hashedPassword = bcrypt.hashSync(password, 10);
    const role = 'user';
    db.query("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)", [username, hashedPassword, role], (err, result) => {
        if (err) {
            console.error("Erreur lors de l'inscription:", err);
            return res.status(500).json({ success: false, message: "Nom d'utilisateur déjà utilisé" });
        }
        res.json({ success: true, message: "Compte créé avec succès" });
    });
});

app.post('/login', (req, res) => {
    const { username, password } = req.body;
    if (!username || !password) 
        return res.status(400).json({ success: false, message: "Données manquantes" });

    db.query(
        "SELECT id, password_hash, role FROM users WHERE username = ?",
        [username],
        (err, results) => {
            if (err || results.length === 0) {
                return res.status(401).json({ success: false, message: "Identifiants incorrects" });
            }

            const user = results[0];

            if (!bcrypt.compareSync(password, user.password_hash)) {
                return res.status(401).json({ success: false, message: "Identifiants incorrects" });
            }
            const token = jwt.sign(
                { id: user.id, role: user.role },
                SECRET_KEY,
                { expiresIn: "2h" }
            );

            res.json({
                success: true,
                userId: user.id,
                role: user.role,
                token
            });
        }
    );
});

function auth(req, res, next) {
  const h = req.headers.authorization || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : null;
  if (!token) return res.status(401).json({ success:false, message:"Token manquant" });

  try {
    req.user = jwt.verify(token, SECRET_KEY);
    next();
  } catch (e) {
    return res.status(401).json({ success:false, message:"Token invalide/expiré" });
  }
}

app.post('/gps', auth, (req, res) => {
  const { boat_name, latitude, longitude, raw_frame } = req.body;

  if (!boat_name || typeof latitude !== "number" || typeof longitude !== "number") {
    return res.status(400).json({ success:false, message:"Données GPS invalides" });
  }

  db.query(
    "INSERT INTO gps_frames (user_id, boat_name, latitude, longitude, raw_frame) VALUES (?, ?, ?, ?, ?)",
    [req.user.id, boat_name, latitude, longitude, raw_frame || ""],
    (err) => {
      if (err) {
        console.error("Erreur INSERT gps_frames:", err);
        return res.status(500).json({ success:false, message:"Erreur DB" });
      }
      res.json({ success:true });
    }
  );
});

app.get('/frames', auth, (req, res) => {
  const limit = Math.min(parseInt(req.query.limit || "200", 10), 1000);

  db.query(
    "SELECT id, boat_name, latitude, longitude, raw_frame, created_at AS date FROM gps_frames ORDER BY id DESC LIMIT ?",
    [limit],
    (err, rows) => {
      if (err) {
        console.error("Erreur SELECT gps_frames:", err);
        return res.status(500).json({ success:false, message:"Erreur DB" });
      }
      res.json({ success:true, frames: rows });
    }
  );
});

app.get('/boats/latest', auth, (req, res) => {
  db.query(
    `
    SELECT gf.*
    FROM gps_frames gf
    INNER JOIN (
      SELECT boat_name, MAX(id) AS max_id
      FROM gps_frames
      GROUP BY boat_name
    ) x ON x.boat_name = gf.boat_name AND x.max_id = gf.id
    ORDER BY gf.boat_name ASC
    `,
    (err, rows) => {
      if (err) {
        console.error("Erreur latest boats:", err);
        return res.status(500).json({ success:false, message:"Erreur DB" });
      }
      res.json({ success:true, boats: rows });
    }
  );
});

app.delete('/gps/:id', auth, (req, res) => {
  const id = parseInt(req.params.id, 10);
  if (!Number.isFinite(id)) {
    return res.status(400).json({ success: false, message: "ID invalide" });
  }

  const isAdmin = req.user?.role === "admin";

  const sql = isAdmin
    ? "DELETE FROM gps_frames WHERE id = ?"
    : "DELETE FROM gps_frames WHERE id = ? AND user_id = ?";

  const params = isAdmin ? [id] : [id, req.user.id];

  db.query(sql, params, (err, result) => {
    if (err) {
      console.error("Erreur DELETE gps_frames:", err);
      return res.status(500).json({ success: false, message: "Erreur DB" });
    }

    if (!result || result.affectedRows === 0) {
      return res.status(404).json({ success: false, message: "Trame introuvable (ou pas autorisé)" });
    }

    res.json({ success: true });
  });
});

app.get('/', (req, res) => {
    res.send('Le serveur adjudicator fonctionne correctement.');
});

app.listen(33002, () => {
    console.log("Serveur adjudicator en cours d'exécution sur le port 33002");
});
