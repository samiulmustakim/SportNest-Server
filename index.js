import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import cookieParser from "cookie-parser";
import jwt from "jsonwebtoken";
import { MongoClient, ObjectId, ServerApiVersion } from "mongodb";
import { betterAuth } from "better-auth";
import { mongodbAdapter } from "better-auth/adapters/mongodb";
import { toNodeHandler, fromNodeHeaders } from "better-auth/node";

dotenv.config();
console.log("CHECK CLIENT ID:", JSON.stringify(process.env.GOOGLE_CLIENT_ID));

const app = express();
const port = process.env.PORT || 8000;
const clientUrl = process.env.CLIENT_URL || "http://localhost:3000";
const authUrl = process.env.BETTER_AUTH_URL || `http://localhost:${port}`;
const isProduction = process.env.NODE_ENV === "production";

if (!process.env.JWT_SECRET || !process.env.BETTER_AUTH_SECRET) {
  console.warn("Warning: JWT_SECRET or BETTER_AUTH_SECRET is missing in .env");
}

const client = new MongoClient(process.env.MONGODB_URI, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  },
});

await client.connect();
const db = client.db("sportnestDB");
const facilitiesCollection = db.collection("facilities");
const bookingsCollection = db.collection("bookings");

const auth = betterAuth({
  database: mongodbAdapter(db),
  secret: process.env.BETTER_AUTH_SECRET,
  baseURL: authUrl,
  basePath: "/api/auth",
  trustedOrigins: ["http://localhost:3000", clientUrl].filter(Boolean),
  emailAndPassword: {
    enabled: true,
    requireEmailVerification: false,
  },
  socialProviders: {
    google: {
      clientId: process.env.GOOGLE_CLIENT_ID || "",
      clientSecret: process.env.GOOGLE_CLIENT_SECRET || "",
    },
  },
  advanced: {
    defaultCookieAttributes: {
      sameSite: isProduction ? "none" : "lax",
      secure: isProduction,
    },
  },
});

app.use(
  cors({
    origin: ["http://localhost:3000", clientUrl].filter(Boolean),
    credentials: true,
  })
);

app.all("/api/auth/*splat", (req, res) => {
  return toNodeHandler(auth)(req, res);
});

app.use(express.json());
app.use(cookieParser());

const getBetterAuthSession = async (req) => {
  try {
    return await auth.api.getSession({
      headers: fromNodeHeaders(req.headers),
    });
  } catch {
    return null;
  }
};

const verifyToken = async (req, res, next) => {
  const token = req.cookies?.sportnest_token;

  if (token) {
    try {
      const decoded = jwt.verify(token, process.env.JWT_SECRET);
      req.user = { email: decoded.email };
      return next();
    } catch {
      return res.status(403).send({ message: "Forbidden" });
    }
  }

  const session = await getBetterAuthSession(req);
  if (session?.user?.email) {
    req.user = { email: session.user.email };
    return next();
  }

  return res.status(401).send({ message: "Unauthorized" });
};

const cookieOptions = {
  httpOnly: true,
  secure: isProduction,
  sameSite: isProduction ? "none" : "lax",
  maxAge: 7 * 24 * 60 * 60 * 1000,
};

app.post("/api/jwt", async (req, res) => {
  const session = await getBetterAuthSession(req);
  const email = session?.user?.email || req.body?.email;

  if (!email) {
    return res.status(401).send({ message: "Unauthorized" });
  }

  const token = jwt.sign({ email }, process.env.JWT_SECRET, { expiresIn: "7d" });
  res.cookie("sportnest_token", token, cookieOptions).send({ success: true });
});

app.post("/api/logout", (req, res) => {
  res
    .clearCookie("sportnest_token", {
      httpOnly: true,
      secure: isProduction,
      sameSite: isProduction ? "none" : "lax",
    })
    .send({ success: true });
});

app.get("/api/facilities", async (req, res) => {
  try {
    const { search, types, limit } = req.query;
    const query = {};

    if (search) {
      query.name = { $regex: String(search), $options: "i" };
    }
    if (types) {
      const list = String(types)
        .split(",")
        .map((item) => item.trim())
        .filter(Boolean);
      if (list.length > 0) {
        query.facility_type = { $in: list };
      }
    }

    let cursor = facilitiesCollection.find(query).sort({ _id: -1 });
    if (limit && Number(limit) > 0) {
      cursor = cursor.limit(Number(limit));
    }

    const data = await cursor.toArray();
    res.send(data);
  } catch {
    res.status(500).send({ message: "Failed to fetch facilities" });
  }
});

app.get("/api/facilities/:id", verifyToken, async (req, res) => {
  const { id } = req.params;
  if (!ObjectId.isValid(id)) return res.status(400).send({ message: "Invalid ID" });

  const facility = await facilitiesCollection.findOne({ _id: new ObjectId(id) });
  if (!facility) return res.status(404).send({ message: "Not found" });
  res.send(facility);
});

app.get("/api/my-facilities", verifyToken, async (req, res) => {
  const email = req.query.email || req.user.email;
  if (req.user.email !== email) return res.status(403).send({ message: "Forbidden" });

  const data = await facilitiesCollection.find({ owner_email: email }).toArray();
  res.send(data);
});

app.post("/api/facilities", verifyToken, async (req, res) => {
  const body = req.body || {};
  if (!body.name || !body.facility_type || !body.location) {
    return res.status(400).send({ message: "Missing required facility fields" });
  }

  const doc = {
    name: String(body.name).trim(),
    facility_type: String(body.facility_type).trim(),
    image: body.image || "",
    location: String(body.location).trim(),
    price_per_hour: Number(body.price_per_hour) || 0,
    capacity: Number(body.capacity) || 1,
    available_slots: Array.isArray(body.available_slots) ? body.available_slots : [],
    description: body.description || "",
    owner_email: req.user.email,
    booking_count: 0,
  };

  const result = await facilitiesCollection.insertOne(doc);
  res.status(201).send(result);
});

app.patch("/api/facilities/:id", verifyToken, async (req, res) => {
  const { id } = req.params;
  if (!ObjectId.isValid(id)) return res.status(400).send({ message: "Invalid ID" });

  const filter = { _id: new ObjectId(id) };
  const existing = await facilitiesCollection.findOne(filter);

  if (!existing) return res.status(404).send({ message: "Not found" });
  if (existing.owner_email !== req.user.email) {
    return res.status(403).send({ message: "Not owner" });
  }

  const body = req.body || {};
  const result = await facilitiesCollection.updateOne(filter, {
    $set: {
      name: body.name ?? existing.name,
      facility_type: body.facility_type ?? existing.facility_type,
      image: body.image ?? existing.image,
      location: body.location ?? existing.location,
      price_per_hour:
        body.price_per_hour !== undefined ? Number(body.price_per_hour) : existing.price_per_hour,
      capacity: body.capacity !== undefined ? Number(body.capacity) : existing.capacity,
      available_slots: Array.isArray(body.available_slots)
        ? body.available_slots
        : existing.available_slots,
      description: body.description ?? existing.description,
    },
  });
  res.send(result);
});

app.delete("/api/facilities/:id", verifyToken, async (req, res) => {
  const { id } = req.params;
  if (!ObjectId.isValid(id)) return res.status(400).send({ message: "Invalid ID" });

  const filter = { _id: new ObjectId(id) };
  const existing = await facilitiesCollection.findOne(filter);

  if (!existing) return res.status(404).send({ message: "Not found" });
  if (existing.owner_email !== req.user.email) {
    return res.status(403).send({ message: "Not owner" });
  }

  const result = await facilitiesCollection.deleteOne(filter);
  res.send(result);
});

app.post("/api/bookings", verifyToken, async (req, res) => {
  const body = req.body || {};
  if (!body.facility_id || !body.booking_date || !body.time_slot) {
    return res.status(400).send({ message: "Missing booking details" });
  }

  const bookingDoc = {
    facility_id: body.facility_id,
    facility_name: body.facility_name || "",
    user_email: req.user.email,
    booking_date: body.booking_date,
    time_slot: body.time_slot,
    hours: Number(body.hours) || 1,
    total_price: Number(body.total_price) || 0,
    status: "pending",
  };

  const result = await bookingsCollection.insertOne(bookingDoc);
  if (ObjectId.isValid(body.facility_id)) {
    await facilitiesCollection.updateOne(
      { _id: new ObjectId(body.facility_id) },
      { $inc: { booking_count: 1 } }
    );
  }
  res.status(201).send(result);
});

app.get("/api/bookings", verifyToken, async (req, res) => {
  const email = req.query.email || req.user.email;
  if (req.user.email !== email) return res.status(403).send({ message: "Forbidden" });

  const data = await bookingsCollection.find({ user_email: email }).toArray();
  res.send(data);
});

app.delete("/api/bookings/:id", verifyToken, async (req, res) => {
  const { id } = req.params;
  if (!ObjectId.isValid(id)) return res.status(400).send({ message: "Invalid ID" });

  const result = await bookingsCollection.deleteOne({
    _id: new ObjectId(id),
    user_email: req.user.email,
  });

  if (result.deletedCount === 0) {
    return res.status(404).send({ message: "Booking not found or not authorized" });
  }

  res.send(result);
});

app.get("/", (req, res) => {
  res.send("SportNest Server Running");
});

app.listen(port, () => {
  console.log(`Server running on port ${port}`);
});

console.log("REAL AUTH GOOGLE ID:", auth.options.socialProviders?.google?.clientId);