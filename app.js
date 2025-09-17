const express = require("express");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const sqlite3 = require("sqlite3");
const { open } = require("sqlite");
const path = require("path");

const app = express();
app.use(express.json());

const dbPath = path.join(__dirname, "twitterClone.db");
let db = null;

const initializeDBAndServer = async () => {
  try {
    db = await open({
      filename: dbPath,
      driver: sqlite3.Database,
    });
    app.listen(3000, () => {
      console.log("Server is running on http://localhost:3000/");
    });
  } catch (e) {
    console.log(`DB Error: ${e.message}`);
    process.exit(1);
  }
};
initializeDBAndServer();

// Middleware for Authentication
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers["authorization"];
  if (authHeader === undefined) {
    return res.status(401).send("Invalid JWT Token");
  }
  const token = authHeader.split(" ")[1];
  jwt.verify(token, "MY_SECRET_KEY", (error, payload) => {
    if (error) {
      return res.status(401).send("Invalid JWT Token");
    }
    req.userId = payload.userId;
    next();
  });
};

// API 1: Register User
app.post("/register/", async (req, res) => {
  const { username, password, name, gender } = req.body;
  const userExists = await db.get("SELECT * FROM user WHERE username = ?", [username]);
  if (userExists) {
    return res.status(400).send("User already exists");
  }
  if (password.length < 6) {
    return res.status(400).send("Password is too short");
  }
  const hashedPassword = await bcrypt.hash(password, 10);
  await db.run(
    "INSERT INTO user (username, password, name, gender) VALUES (?, ?, ?, ?)",
    [username, hashedPassword, name, gender]
  );
  res.send("User created successfully");
});

// API 2: Login
app.post("/login/", async (req, res) => {
  const { username, password } = req.body;
  const user = await db.get("SELECT * FROM user WHERE username = ?", [username]);
  if (!user) {
    return res.status(400).send("Invalid user");
  }
  const isPasswordValid = await bcrypt.compare(password, user.password);
  if (!isPasswordValid) {
    return res.status(400).send("Invalid password");
  }
  const jwtToken = jwt.sign({ userId: user.user_id }, "MY_SECRET_KEY");
  res.send({ jwtToken });
});

// API 3: Get User's Feed Tweets
app.get("/user/tweets/feed/", authenticateToken, async (req, res) => {
  const tweets = await db.all(
    `SELECT username, tweet, date_time as dateTime FROM tweet 
     JOIN user ON tweet.user_id = user.user_id 
     WHERE tweet.user_id IN (SELECT following_user_id FROM follower WHERE follower_user_id = ?) 
     ORDER BY dateTime DESC LIMIT 4;`,
    [req.userId]
  );
  res.send(tweets);
});

// API 4: Get Following List
app.get("/user/following/", authenticateToken, async (req, res) => {
  const following = await db.all(
    `SELECT name FROM user WHERE user_id IN 
     (SELECT following_user_id FROM follower WHERE follower_user_id = ?);`,
    [req.userId]
  );
  res.send(following);
});

// API 5: Get Followers List
app.get("/user/followers/", authenticateToken, async (req, res) => {
  const followers = await db.all(
    `SELECT name FROM user WHERE user_id IN 
     (SELECT follower_user_id FROM follower WHERE following_user_id = ?);`,
    [req.userId]
  );
  res.send(followers);
});

// API 6: Get Tweet Details
app.get("/tweets/:tweetId/", authenticateToken, async (req, res) => {
  const { tweetId } = req.params;
  const tweet = await db.get(
    `SELECT tweet, (SELECT COUNT(*) FROM like WHERE tweet_id = ?) AS likes, 
     (SELECT COUNT(*) FROM reply WHERE tweet_id = ?) AS replies, date_time as dateTime 
     FROM tweet WHERE tweet_id = ? AND user_id IN (SELECT following_user_id FROM follower WHERE follower_user_id = ?);`,
    [tweetId, tweetId, tweetId, req.userId]
  );
  if (!tweet) return res.status(401).send("Invalid Request");
  res.send(tweet);
});

// API 7: Get Users Who Liked a Tweet
app.get("/tweets/:tweetId/likes/", authenticateToken, async (req, res) => {
  const { tweetId } = req.params;
  const users = await db.all(
    `SELECT username FROM user WHERE user_id IN (SELECT user_id FROM like WHERE tweet_id = ?);`,
    [tweetId]
  );
  res.send({ likes: users.map(user => user.username) });
});

// API 8: Get Tweet Replies
app.get("/tweets/:tweetId/replies/", authenticateToken, async (req, res) => {
  const { tweetId } = req.params;
  const replies = await db.all(
    `SELECT name, reply FROM reply JOIN user ON reply.user_id = user.user_id WHERE tweet_id = ?;`,
    [tweetId]
  );
  res.send({ replies });
});

// API 9: Get User Tweets
app.get("/user/tweets/", authenticateToken, async (req, res) => {
  const tweets = await db.all(
    `SELECT tweet, (SELECT COUNT(*) FROM like WHERE tweet_id = tweet.tweet_id) AS likes, 
     (SELECT COUNT(*) FROM reply WHERE tweet_id = tweet.tweet_id) AS replies, date_time as dateTime 
     FROM tweet WHERE user_id = ?;`,
    [req.userId]
  );
  res.send(tweets);
});

// API 10: Create a Tweet
app.post("/user/tweets/", authenticateToken, async (req, res) => {
  const { tweet } = req.body;
  await db.run("INSERT INTO tweet (tweet, user_id, date_time) VALUES (?, ?, datetime('now'))", [tweet, req.userId]);
  res.send("Created a Tweet");
});

// API 11: Delete a Tweet
app.delete("/tweets/:tweetId/", authenticateToken, async (req, res) => {
  const { tweetId } = req.params;
  const tweet = await db.get("SELECT * FROM tweet WHERE tweet_id = ? AND user_id = ?", [tweetId, req.userId]);
  if (!tweet) return res.status(401).send("Invalid Request");
  await db.run("DELETE FROM tweet WHERE tweet_id = ?", [tweetId]);
  res.send("Tweet Removed");
});

module.exports = app;
