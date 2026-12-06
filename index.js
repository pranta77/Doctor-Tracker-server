
import express from "express";
import cors from "cors";
import cookieParser from "cookie-parser";
import helmet from "helmet";
import mongoose from "mongoose";
import dotenv from "dotenv";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import rateLimit from "express-rate-limit";
import crypto from "crypto";
import { Resend } from "resend";

dotenv.config();

const app = express();

const PORT = Number(process.env.PORT) || 5000;
const MONGODB_URI = process.env.MONGODB_URI;
const JWT_SECRET = process.env.JWT_SECRET;
const FRONTEND_URL = process.env.FRONTEND_URL || "http://localhost:3000";
const BACKEND_URL = process.env.BACKEND_URL || "http://localhost:5000";
const EMAIL_FROM = process.env.EMAIL_FROM;
const isProduction = process.env.NODE_ENV === "production";

const resend = process.env.RESEND_API_KEY
  ? new Resend(process.env.RESEND_API_KEY)
  : null;

// ==========================================
// ENVIRONMENT VALIDATION
// ==========================================

if (!MONGODB_URI) {
  throw new Error("MONGODB_URI is missing.");
}

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error("JWT_SECRET must contain at least 32 characters.");
}

if (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD) {
  throw new Error("ADMIN_EMAIL and ADMIN_PASSWORD are required.");
}

if (process.env.ADMIN_PASSWORD.length < 12) {
  throw new Error("ADMIN_PASSWORD must contain at least 12 characters.");
}

// ==========================================
// GLOBAL SECURITY MIDDLEWARE
// ==========================================

app.disable("x-powered-by");

app.use(
  helmet({
    crossOriginResourcePolicy: { policy: "cross-origin" },
  })
);

app.use(
  cors({
    origin: FRONTEND_URL,
    credentials: true,
    methods: ["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type"],
  })
);

app.use(express.json({ limit: "10kb" }));
app.use(express.urlencoded({ extended: false, limit: "10kb" }));
app.use(cookieParser());

// ==========================================
// CSRF ORIGIN PROTECTION
// ==========================================

const allowedOrigins = new Set([FRONTEND_URL]);

app.use((req, res, next) => {
  const unsafeMethods = ["POST", "PATCH", "PUT", "DELETE"];

  if (!unsafeMethods.includes(req.method)) {
    return next();
  }

  const origin = req.get("Origin");

  if (!origin || !allowedOrigins.has(origin)) {
    return res.status(403).json({
      success: false,
      message: "Request blocked: Invalid origin.",
    });
  }

  next();
});

app.use((req, res, next) => {
  res.setHeader("Cache-Control", "no-store");
  next();
});

// ==========================================
// DATABASE MODELS
// ==========================================

const adminSchema = new mongoose.Schema(
  {
    email: {
      type: String,
      required: true,
      unique: true,
      lowercase: true,
      trim: true,
      maxlength: 254,
    },

    passwordHash: {
      type: String,
      required: true,
      select: false,
    },

    role: {
      type: String,
      enum: ["super_admin", "admin", "viewer"],
      default: "super_admin",
    },

    isActive: {
      type: Boolean,
      default: true,
    },

    isEmailVerified: {
      type: Boolean,
      default: false,
    },

    verificationTokenHash: {
      type: String,
      select: false,
    },

    verificationTokenExpires: {
      type: Date,
      select: false,
    },

    sessionVersion: {
      type: Number,
      default: 0,
      min: 0,
    },

    lastLoginAt: {
      type: Date,
      default: null,
    },

    passwordChangedAt: {
      type: Date,
      default: null,
    },
  },
  {
    timestamps: true,
    strict: "throw",
  }
);



const Admin = mongoose.model("Admin", adminSchema);

// ==========================================
// DOCTOR MODEL
// ==========================================

const doctorSchema = new mongoose.Schema(
  {
    name: {
      type: String,
      required: true,
      trim: true,
      maxlength: 100,
    },

    specialization: {
      type: String,
      required: true,
      trim: true,
      maxlength: 100,
    },

    hospital: {
      type: String,
      required: true,
      trim: true,
      maxlength: 150,
    },

    phone: {
      type: String,
      required: true,
      trim: true,
      maxlength: 25,
    },

    email: {
      type: String,
      required: true,
      lowercase: true,
      trim: true,
      maxlength: 254,
    },
  },
  { timestamps: true }
);

doctorSchema.index({ name: 1 });
doctorSchema.index({ specialization: 1 });
doctorSchema.index({ createdAt: -1 });

const Doctor = mongoose.model("Doctor", doctorSchema);

// ==========================================
// PATIENT MODEL
// ==========================================

const patientSchema = new mongoose.Schema(
  {
    name: {
      type: String,
      required: true,
      trim: true,
      maxlength: 100,
    },

    age: {
      type: Number,
      required: true,
      min: 0,
      max: 150,
    },

    gender: {
      type: String,
      required: true,
      enum: ["Male", "Female", "Other"],
    },

    phone: {
      type: String,
      required: true,
      trim: true,
      maxlength: 25,
    },

    condition: {
      type: String,
      required: true,
      trim: true,
      maxlength: 200,
    },

    doctorId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Doctor",
      required: true,
    },
  },
  { timestamps: true }
);

patientSchema.index({ name: 1 });
patientSchema.index({ doctorId: 1 });
patientSchema.index({ createdAt: -1 });

const Patient = mongoose.model("Patient", patientSchema);

// ==========================================
// COOKIE CONFIGURATION
// ==========================================

const cookieOptions = {
  httpOnly: true,
  secure: isProduction,
  sameSite: "lax",
  path: "/",
};

// ==========================================
// RATE LIMITERS
// ==========================================

const loginLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 3,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: {
    success: false,
    message: "Too many login attempts. Try again after one minute.",
  },
});

const verificationLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: {
    success: false,
    message: "Too many verification attempts. Try again later.",
  },
});

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 300,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: {
    success: false,
    message: "Too many requests. Please try again later.",
  },
});

app.use("/api", apiLimiter);

// ==========================================
// COMMON HELPERS
// ==========================================

const isValidId = (id) => mongoose.isValidObjectId(id);

const isValidEmail = (email) =>
  typeof email === "string" &&
  email.length <= 254 &&
  /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);

const escapeRegex = (value) =>
  value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const generateVerificationToken = () =>
  crypto.randomBytes(32).toString("hex");

const hashVerificationToken = (token) =>
  crypto.createHash("sha256").update(token).digest("hex");

const getPagination = (query) => {
  const page = Math.max(
    1,
    Math.min(100000, Number.parseInt(query.page, 10) || 1)
  );

  const limit = Math.min(
    100,
    Math.max(1, Number.parseInt(query.limit, 10) || 10)
  );

  return {
    page,
    limit,
    skip: (page - 1) * limit,
  };
};

const sendPaginatedResponse = (res, data, total, page, limit) => {
  return res.status(200).json({
    success: true,
    data,
    pagination: {
      total,
      page,
      limit,
      totalPages: Math.ceil(total / limit),
    },
  });
};



const getDateFilter = (query, field = "createdAt") => {
  const filter = {};

  const isValidDate = (value) => {
    if (typeof value !== "string") return false;

    if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) {
      return false;
    }

    const date = new Date(`${value}T00:00:00.000Z`);

    return (
      !Number.isNaN(date.getTime()) &&
      date.toISOString().slice(0, 10) === value
    );
  };

  if (query.startDate || query.endDate) {
    const dateFilter = {};

    if (query.startDate) {
      if (!isValidDate(query.startDate)) {
        throw createHttpError(
          "Invalid startDate. Use YYYY-MM-DD format.",
          400
        );
      }

      dateFilter.$gte = new Date(
        `${query.startDate}T00:00:00.000Z`
      );
    }

    if (query.endDate) {
      if (!isValidDate(query.endDate)) {
        throw createHttpError(
          "Invalid endDate. Use YYYY-MM-DD format.",
          400
        );
      }

      dateFilter.$lte = new Date(
        `${query.endDate}T23:59:59.999Z`
      );
    }

    if (
      dateFilter.$gte &&
      dateFilter.$lte &&
      dateFilter.$gte > dateFilter.$lte
    ) {
      throw createHttpError(
        "startDate cannot be after endDate.",
        400
      );
    }

    filter[field] = dateFilter;
  }

  return filter;
};



const isValidString = (value, maxLength = 200) =>
  typeof value === "string" &&
  value.trim().length > 0 &&
  value.trim().length <= maxLength;

const createHttpError = (message, status = 400) => {
  const error = new Error(message);
  error.status = status;
  return error;
};

// ==========================================
// EMAIL SERVICE
// ==========================================


const sendVerificationEmail = async (email, token) => {
  if (!resend || !EMAIL_FROM) {
    console.error("Email service is not configured.");
    return false;
  }

  const verificationUrl =
    `${FRONTEND_URL}/verify-email?token=${encodeURIComponent(token)}`;

  try {
    const { error } = await resend.emails.send({
      from: EMAIL_FROM,
      to: email,
      subject: "Verify Your Doctor Tracker Account",
      html: `
        <div style="font-family:Arial,sans-serif;max-width:600px;margin:auto;padding:30px;">
          <h2 style="color:#0D9488;">Doctor Tracker</h2>
          <h3>Verify Your Email Address</h3>
          <p>Please open the page below to verify your admin account.</p>
          <a href="${verificationUrl}"
            style="display:inline-block;padding:12px 24px;background:#0D9488;color:white;text-decoration:none;border-radius:6px;">
            Continue to Verification
          </a>
          <p>This link expires in 30 minutes.</p>
          <p>If you did not request this email, ignore this message.</p>
        </div>
      `,
    });

    if (error) {
      console.error("Email service error:", error.message);
      return false;
    }

    return true;
  } catch (error) {
    console.error("Email sending failed:", error.message);
    return false;
  }
};


// ==========================================
// JWT SESSION HELPERS
// ==========================================

const createAdminToken = (admin) => {
  return jwt.sign(
    {
      id: admin._id.toString(),
      role: admin.role,
      sessionVersion: admin.sessionVersion,
    },
    JWT_SECRET,
    {
      expiresIn: "1d",
      issuer: "doctor-tracker-api",
      audience: "doctor-tracker-client",
    }
  );
};

const setAuthCookie = (res, token) => {
  res.cookie("token", token, {
    ...cookieOptions,
    maxAge: 24 * 60 * 60 * 1000,
  });
};

const clearAuthCookie = (res) => {
  res.clearCookie("token", cookieOptions);
};

// ==========================================
// AUTHENTICATION MIDDLEWARE
// ==========================================


const authenticateAdmin = async (req, res, next) => {
  try {
    const token = req.cookies?.token;

    if (!token) {
      return res.status(401).json({
        success: false,
        message: "Authentication required",
      });
    }

    const decoded = jwt.verify(token, JWT_SECRET, {
      issuer: "doctor-tracker-api",
      audience: "doctor-tracker-client",
    });

    if (
      typeof decoded !== "object" ||
      !decoded ||
      !isValidId(decoded.id) ||
      !Number.isInteger(decoded.sessionVersion)
    ) {
      clearAuthCookie(res);

      return res.status(401).json({
        success: false,
        message: "Invalid authentication token",
      });
    }

    const admin = await Admin.findById(decoded.id).select(
      "_id email role isActive isEmailVerified sessionVersion"
    );

    if (
      !admin ||
      !admin.isActive ||
      !admin.isEmailVerified ||
      admin.sessionVersion !== decoded.sessionVersion
    ) {
      clearAuthCookie(res);

      return res.status(401).json({
        success: false,
        message: "Session expired. Please log in again.",
      });
    }

    req.admin = admin;

    return next();
  } catch (error) {
    clearAuthCookie(res);

    if (
      error.name === "TokenExpiredError" ||
      error.name === "JsonWebTokenError" ||
      error.name === "NotBeforeError"
    ) {
      return res.status(401).json({
        success: false,
        message: "Invalid or expired session",
      });
    }

    return next(error);
  }
};


// ==========================================
// ROLE AUTHORIZATION
// ==========================================


const requireRole = (...roles) => {
  return (req, res, next) => {
    if (!req.admin || !roles.includes(req.admin.role)) {
      return res.status(403).json({
        success: false,
        message: "You do not have permission to perform this action.",
      });
    }

    return next();
  };
};


// ==========================================
// HEALTH CHECK
// ==========================================

app.get("/", (req, res) => {
  res.status(200).json({
    success: true,
    message: "Doctor Tracker API is running!",
  });
});

app.get("/api/health", (req, res) => {
  res.status(200).json({
    success: true,
    database:
      mongoose.connection.readyState === 1 ? "connected" : "disconnected",
  });
});

// ==========================================
// EMAIL VERIFICATION
// ==========================================


app.post(
  "/api/auth/verify-email",
  verificationLimiter,
  async (req, res, next) => {
    try {
      const { token } = req.body;

      if (typeof token !== "string" || !/^[a-f0-9]{64}$/i.test(token)) {
        return res.status(400).json({
          success: false,
          message: "Invalid verification token.",
        });
      }

      const tokenHash = hashVerificationToken(token);

      const admin = await Admin.findOne({
        verificationTokenHash: tokenHash,
        verificationTokenExpires: { $gt: new Date() },
      }).select("+verificationTokenHash +verificationTokenExpires");

      if (!admin || !admin.isActive) {
        return res.status(400).json({
          success: false,
          message: "Invalid or expired verification link. Request a new verification email.",
        });
      }

      admin.isEmailVerified = true;
      admin.verificationTokenHash = undefined;
      admin.verificationTokenExpires = undefined;

      await admin.save();

      return res.status(200).json({
        success: true,
        message: "Email verified successfully. You can now log in.",
      });
    } catch (error) {
      next(error);
    }
  }
);


// ==========================================
// RESEND VERIFICATION EMAIL
// ==========================================

app.post(
  "/api/auth/resend-verification",
  verificationLimiter,
  async (req, res, next) => {
    try {
      const email =
        typeof req.body?.email === "string"
          ? req.body.email.trim().toLowerCase()
          : "";

      if (!isValidEmail(email)) {
        return res.status(400).json({
          success: false,
          message: "Please provide a valid email.",
        });
      }

      const admin = await Admin.findOne({ email }).select(
        "+verificationTokenHash +verificationTokenExpires"
      );

      const response = {
        success: true,
        message:
          "If the account requires verification, an email will be sent.",
      };

      if (!admin || admin.isEmailVerified || !admin.isActive) {
        return res.status(200).json(response);
      }

      const token = generateVerificationToken();

      admin.verificationTokenHash = hashVerificationToken(token);
      admin.verificationTokenExpires = new Date(
        Date.now() + 30 * 60 * 1000
      );

      await admin.save();

      const sent = await sendVerificationEmail(email, token);

      if (!sent) {
        return res.status(503).json({
          success: false,
          message: "Unable to send verification email. Try again later.",
        });
      }

      return res.status(200).json(response);
    } catch (error) {
      next(error);
    }
  }
);

// ==========================================
// ADMIN LOGIN
// ==========================================

app.post("/api/auth/login", loginLimiter, async (req, res, next) => {
  try {
    const email =
      typeof req.body?.email === "string"
        ? req.body.email.trim().toLowerCase()
        : "";

    const password = req.body?.password;

    if (
      !isValidEmail(email) ||
      typeof password !== "string" ||
      password.length === 0 ||
      password.length > 128
    ) {
      return res.status(400).json({
        success: false,
        message: "Please provide a valid email and password.",
      });
    }

    const admin = await Admin.findOne({ email }).select("+passwordHash");

    if (!admin) {
      return res.status(401).json({
        success: false,
        message: "Invalid email or password.",
      });
    }

    const passwordMatches = await bcrypt.compare(
      password,
      admin.passwordHash
    );

    if (!passwordMatches) {
      return res.status(401).json({
        success: false,
        message: "Invalid email or password.",
      });
    }

    if (!admin.isActive) {
      return res.status(403).json({
        success: false,
        message: "Your account has been deactivated.",
      });
    }

    if (!admin.isEmailVerified) {
      return res.status(403).json({
        success: false,
        message: "Please verify your email before logging in.",
        code: "EMAIL_NOT_VERIFIED",
      });
    }

    admin.lastLoginAt = new Date();
    await admin.save();

    const token = createAdminToken(admin);

    setAuthCookie(res, token);

    return res.status(200).json({
      success: true,
      message: "Login successful",
      admin: {
        id: admin._id,
        email: admin.email,
        role: admin.role,
      },
    });
  } catch (error) {
    next(error);
  }
});

// ==========================================
// CURRENT ADMIN
// ==========================================

app.get("/api/auth/me", authenticateAdmin, (req, res) => {
  return res.status(200).json({
    success: true,
    admin: {
      id: req.admin._id,
      email: req.admin.email,
      role: req.admin.role,
    },
  });
});

// ==========================================
// ADMIN LOGOUT
// ==========================================

app.post("/api/auth/logout", authenticateAdmin, async (req, res, next) => {
  try {
    await Admin.updateOne(
      { _id: req.admin._id },
      { $inc: { sessionVersion: 1 } }
    );

    clearAuthCookie(res);

    return res.status(200).json({
      success: true,
      message: "Logout successful",
    });
  } catch (error) {
    next(error);
  }
});

// ==========================================
// CHANGE ADMIN PASSWORD
// ==========================================

app.patch(
  "/api/auth/change-password",
  authenticateAdmin,
  async (req, res, next) => {
    try {
      const { currentPassword, newPassword } = req.body || {};

      if (
        typeof currentPassword !== "string" ||
        typeof newPassword !== "string"
      ) {
        return res.status(400).json({
          success: false,
          message: "Current password and new password are required.",
        });
      }

      if (
        newPassword.length < 12 ||
        newPassword.length > 128 ||
        !/[a-z]/.test(newPassword) ||
        !/[A-Z]/.test(newPassword) ||
        !/[0-9]/.test(newPassword) ||
        !/[^a-zA-Z0-9]/.test(newPassword)
      ) {
        return res.status(400).json({
          success: false,
          message:
            "New password must be at least 12 characters and include uppercase, lowercase, number and special character.",
        });
      }

      const admin = await Admin.findById(req.admin._id).select(
        "+passwordHash"
      );

      if (!admin) {
        return res.status(404).json({
          success: false,
          message: "Admin account not found.",
        });
      }

      const matches = await bcrypt.compare(
        currentPassword,
        admin.passwordHash
      );

      if (!matches) {
        return res.status(401).json({
          success: false,
          message: "Current password is incorrect.",
        });
      }

      const samePassword = await bcrypt.compare(
        newPassword,
        admin.passwordHash
      );

      if (samePassword) {
        return res.status(400).json({
          success: false,
          message: "New password must be different from the current password.",
        });
      }

      admin.passwordHash = await bcrypt.hash(newPassword, 12);
      admin.passwordChangedAt = new Date();
      admin.sessionVersion += 1;

      await admin.save();

      clearAuthCookie(res);

      return res.status(200).json({
        success: true,
        message: "Password changed successfully. Please log in again.",
      });
    } catch (error) {
      next(error);
    }
  }
);

// ==========================================
// DOCTOR ROUTES
// ==========================================

// Create Doctor

app.post(
  "/api/doctors",
  authenticateAdmin,
  requireRole("super_admin", "admin"),
  async (req, res, next) => {
    try {
      const { name, specialization, hospital, phone, email } = req.body || {};

      if (
        !isValidString(name, 100) ||
        !isValidString(specialization, 100) ||
        !isValidString(hospital, 150) ||
        !isValidString(phone, 25) ||
        typeof email !== "string" ||
        !isValidEmail(email.trim())
      ) {
        return res.status(400).json({
          success: false,
          message: "Please provide valid values for all doctor fields.",
        });
      }

      const doctor = await Doctor.create({
        name: name.trim(),
        specialization: specialization.trim(),
        hospital: hospital.trim(),
        phone: phone.trim(),
        email: email.trim().toLowerCase(),
      });

      return res.status(201).json({
        success: true,
        message: "Doctor created successfully",
        doctor,
      });
    } catch (error) {
      next(error);
    }
  }
);


// Get All Doctors
app.get(
  "/api/doctors",
  authenticateAdmin,
  async (req, res, next) => {
    try {
      const { page, limit, skip } = getPagination(req.query);
      const filter = { ...getDateFilter(req.query) };

      if (req.query.search !== undefined) {
        if (
          typeof req.query.search !== "string" ||
          req.query.search.length > 100
        ) {
          return res.status(400).json({
            success: false,
            message: "Invalid search query.",
          });
        }

        const search = escapeRegex(req.query.search.trim());

        if (search) {
          filter.$or = [
            { name: { $regex: search, $options: "i" } },
            { email: { $regex: search, $options: "i" } },
            { specialization: { $regex: search, $options: "i" } },
            { hospital: { $regex: search, $options: "i" } },
          ];
        }
      }

      if (req.query.specialization !== undefined) {
        if (
          typeof req.query.specialization !== "string" ||
          req.query.specialization.length > 100
        ) {
          return res.status(400).json({
            success: false,
            message: "Invalid specialization filter.",
          });
        }

        filter.specialization = {
          $regex: escapeRegex(req.query.specialization.trim()),
          $options: "i",
        };
      }

      const [doctors, total] = await Promise.all([
        Doctor.find(filter)
          .sort({ createdAt: -1 })
          .skip(skip)
          .limit(limit)
          .lean(),
        Doctor.countDocuments(filter),
      ]);

      return sendPaginatedResponse(res, doctors, total, page, limit);
    } catch (error) {
      next(error);
    }
  }
);

// Get Single Doctor
app.get(
  "/api/doctors/:id",
  authenticateAdmin,
  async (req, res, next) => {
    try {
      if (!isValidId(req.params.id)) {
        return res.status(400).json({
          success: false,
          message: "Invalid doctor ID.",
        });
      }

      const doctor = await Doctor.findById(req.params.id).lean();

      if (!doctor) {
        return res.status(404).json({
          success: false,
          message: "Doctor not found.",
        });
      }

      const patientCount = await Patient.countDocuments({
        doctorId: doctor._id,
      });

      return res.status(200).json({
        success: true,
        doctor,
        patientCount,
      });
    } catch (error) {
      next(error);
    }
  }
);

// Update Doctor

app.patch(
  "/api/doctors/:id",
  authenticateAdmin,
  requireRole("super_admin", "admin"),
  async (req, res, next) => {
    try {
      if (!isValidId(req.params.id)) {
        return res.status(400).json({
          success: false,
          message: "Invalid doctor ID.",
        });
      }

      const allowedFields = [
        "name",
        "specialization",
        "hospital",
        "phone",
        "email",
      ];

      const updates = {};

      for (const field of allowedFields) {
        if (req.body?.[field] !== undefined) {
          const value = req.body[field];

          const maxLength =
            field === "hospital" ? 150 :
            field === "email" ? 254 : 100;

          if (
            typeof value !== "string" ||
            !isValidString(value, maxLength)
          ) {
            return res.status(400).json({
              success: false,
              message: `Invalid ${field}.`,
            });
          }

          updates[field] = value.trim();
        }
      }

      if (Object.keys(updates).length === 0) {
        return res.status(400).json({
          success: false,
          message: "No valid fields provided for update.",
        });
      }

      if (updates.email !== undefined) {
        updates.email = updates.email.toLowerCase();

        if (!isValidEmail(updates.email)) {
          return res.status(400).json({
            success: false,
            message: "Please provide a valid email.",
          });
        }
      }

      const doctor = await Doctor.findByIdAndUpdate(
        req.params.id,
        { $set: updates },
        { new: true, runValidators: true }
      );

      if (!doctor) {
        return res.status(404).json({
          success: false,
          message: "Doctor not found.",
        });
      }

      return res.status(200).json({
        success: true,
        message: "Doctor updated successfully",
        doctor,
      });
    } catch (error) {
      next(error);
    }
  }
);


// Delete Doctor
app.delete(
  "/api/doctors/:id",
  authenticateAdmin,
  requireRole("super_admin", "admin"),
  async (req, res, next) => {
    try {
      if (!isValidId(req.params.id)) {
        return res.status(400).json({
          success: false,
          message: "Invalid doctor ID.",
        });
      }

      const doctor = await Doctor.findById(req.params.id);

      if (!doctor) {
        return res.status(404).json({
          success: false,
          message: "Doctor not found.",
        });
      }

      const patientCount = await Patient.countDocuments({
        doctorId: doctor._id,
      });

      if (patientCount > 0) {
        return res.status(409).json({
          success: false,
          message:
            "This doctor has assigned patients. Reassign them before deleting the doctor.",
          patientCount,
        });
      }

      await Doctor.deleteOne({ _id: doctor._id });

      return res.status(200).json({
        success: true,
        message: "Doctor deleted successfully",
      });
    } catch (error) {
      next(error);
    }
  }
);

// Get Doctor's Patients
app.get(
  "/api/doctors/:id/patients",
  authenticateAdmin,
  async (req, res, next) => {
    try {
      if (!isValidId(req.params.id)) {
        return res.status(400).json({
          success: false,
          message: "Invalid doctor ID.",
        });
      }

      const doctor = await Doctor.findById(req.params.id).select("_id");

      if (!doctor) {
        return res.status(404).json({
          success: false,
          message: "Doctor not found.",
        });
      }

      const { page, limit, skip } = getPagination(req.query);

      const filter = {
        doctorId: doctor._id,
        ...getDateFilter(req.query),
      };

      if (req.query.search !== undefined) {
        if (
          typeof req.query.search !== "string" ||
          req.query.search.length > 100
        ) {
          return res.status(400).json({
            success: false,
            message: "Invalid search query.",
          });
        }

        const search = escapeRegex(req.query.search.trim());

        if (search) {
          filter.name = {
            $regex: search,
            $options: "i",
          };
        }
      }

      const [patients, total] = await Promise.all([
        Patient.find(filter)
          .sort({ createdAt: -1 })
          .skip(skip)
          .limit(limit)
          .populate("doctorId", "name specialization hospital")
          .lean(),
        Patient.countDocuments(filter),
      ]);

      return sendPaginatedResponse(res, patients, total, page, limit);
    } catch (error) {
      next(error);
    }
  }
);

// Create Patient Under a Doctor

app.post(
  "/api/doctors/:id/patients",
  authenticateAdmin,
  requireRole("super_admin", "admin"),
  async (req, res, next) => {
    try {
      if (!isValidId(req.params.id)) {
        return res.status(400).json({
          success: false,
          message: "Invalid doctor ID.",
        });
      }

      const doctor = await Doctor.findById(req.params.id).select("_id");

      if (!doctor) {
        return res.status(404).json({
          success: false,
          message: "Doctor not found.",
        });
      }

      const { name, age, gender, phone, condition } = req.body || {};

      if (
        !isValidString(name, 100) ||
        !isValidString(phone, 25) ||
        !isValidString(condition, 200) ||
        typeof gender !== "string" ||
        !["Male", "Female", "Other"].includes(gender)
      ) {
        return res.status(400).json({
          success: false,
          message: "Please provide valid patient details.",
        });
      }

      if (
        age === undefined ||
        age === null ||
        (typeof age !== "number" && typeof age !== "string") ||
        (typeof age === "string" && age.trim() === "")
      ) {
        return res.status(400).json({
          success: false,
          message: "Patient age is required.",
        });
      }

      const patientAge = Number(age);

      if (
        !Number.isInteger(patientAge) ||
        patientAge < 0 ||
        patientAge > 150
      ) {
        return res.status(400).json({
          success: false,
          message: "Patient age must be a whole number between 0 and 150.",
        });
      }

      const patient = await Patient.create({
        name: name.trim(),
        age: patientAge,
        gender,
        phone: phone.trim(),
        condition: condition.trim(),
        doctorId: doctor._id,
      });

      return res.status(201).json({
        success: true,
        message: "Patient added to doctor successfully",
        patient,
      });
    } catch (error) {
      next(error);
    }
  }
);

// ==========================================
// PATIENT ROUTES
// ==========================================

// Create Patient

app.post(
  "/api/patients",
  authenticateAdmin,
  requireRole("super_admin", "admin"),
  async (req, res, next) => {
    try {
      const { name, age, gender, phone, condition, doctorId } =
        req.body || {};

      if (
        !isValidString(name, 100) ||
        !isValidString(phone, 25) ||
        !isValidString(condition, 200) ||
        typeof gender !== "string" ||
        !["Male", "Female", "Other"].includes(gender) ||
        typeof doctorId !== "string" ||
        !doctorId.trim()
      ) {
        return res.status(400).json({
          success: false,
          message: "Please provide valid patient details.",
        });
      }

      if (!isValidId(doctorId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid doctor ID.",
        });
      }

      if (
        age === undefined ||
        age === null ||
        (typeof age !== "number" && typeof age !== "string") ||
        (typeof age === "string" && age.trim() === "")
      ) {
        return res.status(400).json({
          success: false,
          message: "Patient age is required.",
        });
      }

      const patientAge = Number(age);

      if (
        !Number.isInteger(patientAge) ||
        patientAge < 0 ||
        patientAge > 150
      ) {
        return res.status(400).json({
          success: false,
          message: "Patient age must be a whole number between 0 and 150.",
        });
      }

      const doctor = await Doctor.findById(doctorId).select("_id");

      if (!doctor) {
        return res.status(404).json({
          success: false,
          message: "Assigned doctor not found.",
        });
      }

      const patient = await Patient.create({
        name: name.trim(),
        age: patientAge,
        gender,
        phone: phone.trim(),
        condition: condition.trim(),
        doctorId: doctor._id,
      });

      return res.status(201).json({
        success: true,
        message: "Patient created successfully",
        patient,
      });
    } catch (error) {
      next(error);
    }
  }
);

// Get All Patients
app.get(
  "/api/patients",
  authenticateAdmin,
  async (req, res, next) => {
    try {
      const { page, limit, skip } = getPagination(req.query);

      const filter = {
        ...getDateFilter(req.query),
      };

      if (req.query.search !== undefined) {
        if (
          typeof req.query.search !== "string" ||
          req.query.search.length > 100
        ) {
          return res.status(400).json({
            success: false,
            message: "Invalid search query.",
          });
        }

        const search = escapeRegex(req.query.search.trim());

        if (search) {
          filter.$or = [
            { name: { $regex: search, $options: "i" } },
            { phone: { $regex: search, $options: "i" } },
            { condition: { $regex: search, $options: "i" } },
          ];
        }
      }

      if (req.query.gender !== undefined) {
        if (!["Male", "Female", "Other"].includes(req.query.gender)) {
          return res.status(400).json({
            success: false,
            message: "Invalid gender filter.",
          });
        }

        filter.gender = req.query.gender;
      }

      if (req.query.doctorId !== undefined) {
        if (!isValidId(req.query.doctorId)) {
          return res.status(400).json({
            success: false,
            message: "Invalid doctor ID.",
          });
        }

        filter.doctorId = req.query.doctorId;
      }

      const [patients, total] = await Promise.all([
        Patient.find(filter)
          .populate("doctorId", "name specialization hospital")
          .sort({ createdAt: -1 })
          .skip(skip)
          .limit(limit)
          .lean(),
        Patient.countDocuments(filter),
      ]);

      return sendPaginatedResponse(res, patients, total, page, limit);
    } catch (error) {
      next(error);
    }
  }
);

// Get Single Patient
app.get(
  "/api/patients/:id",
  authenticateAdmin,
  async (req, res, next) => {
    try {
      if (!isValidId(req.params.id)) {
        return res.status(400).json({
          success: false,
          message: "Invalid patient ID.",
        });
      }

      const patient = await Patient.findById(req.params.id)
        .populate(
          "doctorId",
          "name specialization hospital phone email"
        )
        .lean();

      if (!patient) {
        return res.status(404).json({
          success: false,
          message: "Patient not found.",
        });
      }

      return res.status(200).json({
        success: true,
        patient,
      });
    } catch (error) {
      next(error);
    }
  }
);

// Update Patient

app.patch(
  "/api/patients/:id",
  authenticateAdmin,
  requireRole("super_admin", "admin"),
  async (req, res, next) => {
    try {
      if (!isValidId(req.params.id)) {
        return res.status(400).json({
          success: false,
          message: "Invalid patient ID.",
        });
      }

      const allowedFields = [
        "name",
        "age",
        "gender",
        "phone",
        "condition",
        "doctorId",
      ];

      const updates = {};

      for (const field of allowedFields) {
        if (req.body?.[field] !== undefined) {
          updates[field] = req.body[field];
        }
      }

      if (Object.keys(updates).length === 0) {
        return res.status(400).json({
          success: false,
          message: "No valid fields provided for update.",
        });
      }

      if (updates.name !== undefined) {
        if (!isValidString(updates.name, 100)) {
          return res.status(400).json({
            success: false,
            message: "Invalid patient name.",
          });
        }

        updates.name = updates.name.trim();
      }

      if (updates.phone !== undefined) {
        if (!isValidString(updates.phone, 25)) {
          return res.status(400).json({
            success: false,
            message: "Invalid patient phone.",
          });
        }

        updates.phone = updates.phone.trim();
      }

      if (updates.condition !== undefined) {
        if (!isValidString(updates.condition, 200)) {
          return res.status(400).json({
            success: false,
            message: "Invalid patient condition.",
          });
        }

        updates.condition = updates.condition.trim();
      }

      if (updates.age !== undefined) {
        if (
          (typeof updates.age !== "number" &&
            typeof updates.age !== "string") ||
          (typeof updates.age === "string" &&
            updates.age.trim() === "")
        ) {
          return res.status(400).json({
            success: false,
            message: "Invalid patient age.",
          });
        }

        const patientAge = Number(updates.age);

        if (
          !Number.isInteger(patientAge) ||
          patientAge < 0 ||
          patientAge > 150
        ) {
          return res.status(400).json({
            success: false,
            message: "Patient age must be a whole number between 0 and 150.",
          });
        }

        updates.age = patientAge;
      }

      if (updates.gender !== undefined) {
        if (
          typeof updates.gender !== "string" ||
          !["Male", "Female", "Other"].includes(updates.gender)
        ) {
          return res.status(400).json({
            success: false,
            message: "Invalid patient gender.",
          });
        }
      }

      if (updates.doctorId !== undefined) {
        if (
          typeof updates.doctorId !== "string" ||
          !isValidId(updates.doctorId)
        ) {
          return res.status(400).json({
            success: false,
            message: "Invalid doctor ID.",
          });
        }

        const doctor = await Doctor.findById(updates.doctorId).select("_id");

        if (!doctor) {
          return res.status(404).json({
            success: false,
            message: "Assigned doctor not found.",
          });
        }

        updates.doctorId = doctor._id;
      }

      const patient = await Patient.findByIdAndUpdate(
        req.params.id,
        { $set: updates },
        { new: true, runValidators: true }
      ).populate("doctorId", "name specialization hospital");

      if (!patient) {
        return res.status(404).json({
          success: false,
          message: "Patient not found.",
        });
      }

      return res.status(200).json({
        success: true,
        message: "Patient updated successfully",
        patient,
      });
    } catch (error) {
      next(error);
    }
  }
);


// Delete Patient
app.delete(
  "/api/patients/:id",
  authenticateAdmin,
  requireRole("super_admin", "admin"),
  async (req, res, next) => {
    try {
      if (!isValidId(req.params.id)) {
        return res.status(400).json({
          success: false,
          message: "Invalid patient ID.",
        });
      }

      const patient = await Patient.findByIdAndDelete(req.params.id);

      if (!patient) {
        return res.status(404).json({
          success: false,
          message: "Patient not found.",
        });
      }

      return res.status(200).json({
        success: true,
        message: "Patient deleted successfully",
      });
    } catch (error) {
      next(error);
    }
  }
);

// ==========================================
// DASHBOARD ROUTES
// ==========================================


app.get(
  "/api/dashboard/stats",
  authenticateAdmin,
  async (req, res, next) => {
    try {
      const [
        totalDoctors,
        totalPatients,
        recentDoctors,
        recentPatients,
        patientsPerDoctor,
        monthlyPatients,
      ] = await Promise.all([
        // Total doctors
        Doctor.countDocuments(),

        // Total patients
        Patient.countDocuments(),

        // Recently added doctors
        Doctor.find()
          .sort({ createdAt: -1 })
          .limit(5)
          .select("name specialization hospital createdAt")
          .lean(),

        // Recently added patients with assigned doctor
        Patient.find()
          .sort({ createdAt: -1 })
          .limit(5)
          .populate("doctorId", "name")
          .select("name age gender condition doctorId createdAt")
          .lean(),

        // Patient count for every doctor, including doctors with zero patients
        Doctor.aggregate([
          {
            $lookup: {
              from: Patient.collection.name,
              let: { doctorId: "$_id" },
              pipeline: [
                {
                  $match: {
                    $expr: {
                      $eq: ["$doctorId", "$$doctorId"],
                    },
                  },
                },
                {
                  $count: "count",
                },
              ],
              as: "patientStats",
            },
          },
          {
            $project: {
              _id: 0,
              doctorId: "$_id",
              doctorName: "$name",
              specialization: 1,
              patientCount: {
                $ifNull: [
                  { $arrayElemAt: ["$patientStats.count", 0] },
                  0,
                ],
              },
            },
          },
          {
            $sort: {
              patientCount: -1,
              doctorName: 1,
            },
          },
          {
            $limit: 20,
          },
        ]),

        // All-time monthly patient registration statistics
        Patient.aggregate([
          {
            $group: {
              _id: {
                year: { $year: "$createdAt" },
                month: { $month: "$createdAt" },
              },
              patientCount: { $sum: 1 },
            },
          },
          {
            $sort: {
              "_id.year": 1,
              "_id.month": 1,
            },
          },
          {
            $project: {
              _id: 0,
              year: "$_id.year",
              month: "$_id.month",
              patientCount: 1,
            },
          },
        ]),
      ]);

      return res.status(200).json({
        success: true,
        stats: {
          totalDoctors,
          totalPatients,
        },
        patientsPerDoctor,
        monthlyPatients,
        recentDoctors,
        recentPatients,
      });
    } catch (error) {
      next(error);
    }
  }
);


// ==========================================
// INITIAL ADMIN SEED
// ==========================================


const seedAdmin = async () => {
  const email = process.env.ADMIN_EMAIL?.trim().toLowerCase();
  const password = process.env.ADMIN_PASSWORD;

  // Temporary debugging
  

  if (!isValidEmail(email)) {
    throw new Error("ADMIN_EMAIL is invalid.");
  }

  if (typeof password !== "string" || password.length < 12) {
    throw new Error("ADMIN_PASSWORD must be at least 12 characters.");
  }

  let admin = await Admin.findOne({ email }).select(
    "+passwordHash +verificationTokenHash +verificationTokenExpires"
  );

  if (!admin) {
    const passwordHash = await bcrypt.hash(password, 12);

    admin = await Admin.create({
      email,
      passwordHash,
      role: "super_admin",
      isActive: true,
      isEmailVerified: false,
    });

    console.log("Initial admin account created.");
  } else {
  console.log("Existing admin account found.");

  if (admin.role !== "super_admin") {
    admin.role = "super_admin";
    await admin.save();
    console.log("Configured admin promoted to super_admin.");
  }
}

  if (!admin.isEmailVerified) {
    const existingTokenIsValid =
      admin.verificationTokenHash &&
      admin.verificationTokenExpires &&
      admin.verificationTokenExpires > new Date();

    if (!existingTokenIsValid) {
      const token = generateVerificationToken();

      admin.verificationTokenHash = hashVerificationToken(token);
      admin.verificationTokenExpires = new Date(
        Date.now() + 30 * 60 * 1000
      );

      await admin.save();

      const sent = await sendVerificationEmail(email, token);

      console.log(
        sent
          ? "Admin verification email sent."
          : "Admin verification email failed."
      );
    } else {
      console.log("A valid admin verification token already exists.");
    }
  } else {
    console.log("Admin email already verified.");
  }
};





app.post(
  "/api/admins",
  authenticateAdmin,
  requireRole("super_admin"),
  async (req, res, next) => {
    try {
      const { email, password, role } = req.body || {};

      // Validate email
      if (
        typeof email !== "string" ||
        !isValidEmail(email.trim()) ||
        email.trim().length > 254
      ) {
        return res.status(400).json({
          success: false,
          message: "Please provide a valid email address.",
        });
      }

      // Validate password
      if (
        typeof password !== "string" ||
        password.length < 12 ||
        password.length > 128 ||
        !/[a-z]/.test(password) ||
        !/[A-Z]/.test(password) ||
        !/[0-9]/.test(password) ||
        !/[^A-Za-z0-9]/.test(password)
      ) {
        return res.status(400).json({
          success: false,
          message:
            "Password must be 12-128 characters and include uppercase, lowercase, number and special character.",
        });
      }

      // Only admin and viewer roles can be created
      if (!["admin", "viewer"].includes(role)) {
        return res.status(400).json({
          success: false,
          message: "Invalid admin role.",
        });
      }

      const normalizedEmail = email.trim().toLowerCase();

      const existingAdmin = await Admin.findOne({
        email: normalizedEmail,
      }).select("_id");

      if (existingAdmin) {
        return res.status(409).json({
          success: false,
          message: "An account with this email already exists.",
        });
      }

      const passwordHash = await bcrypt.hash(password, 12);
      const token = generateVerificationToken();

      const admin = await Admin.create({
        email: normalizedEmail,
        passwordHash,
        role,
        isActive: true,
        isEmailVerified: false,
        verificationTokenHash: hashVerificationToken(token),
        verificationTokenExpires: new Date(
          Date.now() + 30 * 60 * 1000
        ),
      });

      const emailSent = await sendVerificationEmail(
        normalizedEmail,
        token
      );

      return res.status(201).json({
        success: true,
        message: emailSent
          ? "Admin account created. Verification email sent."
          : "Admin account created, but verification email could not be sent. Please resend verification.",
        admin: {
          id: admin._id,
          email: admin.email,
          role: admin.role,
          isActive: admin.isActive,
          isEmailVerified: admin.isEmailVerified,
        },
        emailSent,
      });
    } catch (error) {
      if (error.code === 11000) {
        return res.status(409).json({
          success: false,
          message: "An account with this email already exists.",
        });
      }

      next(error);
    }
  }
);



app.get(
  "/api/admins",
  authenticateAdmin,
  requireRole("super_admin"),
  async (req, res, next) => {
    try {
      const admins = await Admin.find()
        .select(
          "_id email role isActive isEmailVerified lastLoginAt createdAt"
        )
        .sort({ createdAt: -1 })
        .lean();

      return res.status(200).json({
        success: true,
        total: admins.length,
        admins,
      });
    } catch (error) {
      next(error);
    }
  }
);


app.patch(
  "/api/admins/:id/role",
  authenticateAdmin,
  requireRole("super_admin"),
  async (req, res, next) => {
    try {
      const { id } = req.params;
      const { role } = req.body || {};

      if (!isValidId(id)) {
        return res.status(400).json({
          success: false,
          message: "Invalid admin ID.",
        });
      }

      if (!["admin", "viewer"].includes(role)) {
        return res.status(400).json({
          success: false,
          message: "Invalid admin role.",
        });
      }

      if (req.admin._id.toString() === id) {
        return res.status(400).json({
          success: false,
          message: "You cannot change your own role.",
        });
      }

      const admin = await Admin.findByIdAndUpdate(
        id,
        { $set: { role } },
        { new: true, runValidators: true }
      ).select(
        "_id email role isActive isEmailVerified lastLoginAt"
      );

      if (!admin) {
        return res.status(404).json({
          success: false,
          message: "Admin not found.",
        });
      }

      return res.status(200).json({
        success: true,
        message: "Admin role updated successfully.",
        admin,
      });
    } catch (error) {
      next(error);
    }
  }
);


app.patch(
  "/api/admins/:id/status",
  authenticateAdmin,
  requireRole("super_admin"),
  async (req, res, next) => {
    try {
      const { id } = req.params;
      const { isActive } = req.body || {};

      if (!isValidId(id)) {
        return res.status(400).json({
          success: false,
          message: "Invalid admin ID.",
        });
      }

      if (typeof isActive !== "boolean") {
        return res.status(400).json({
          success: false,
          message: "isActive must be true or false.",
        });
      }

      if (req.admin._id.toString() === id) {
        return res.status(400).json({
          success: false,
          message: "You cannot deactivate your own account.",
        });
      }

      const admin = await Admin.findById(id);

      if (!admin) {
        return res.status(404).json({
          success: false,
          message: "Admin not found.",
        });
      }

      if (admin.role === "super_admin") {
        return res.status(403).json({
          success: false,
          message: "Super admin status cannot be changed here.",
        });
      }

      admin.isActive = isActive;

      // Immediately invalidate existing sessions
      admin.sessionVersion += 1;

      await admin.save();

      return res.status(200).json({
        success: true,
        message: isActive
          ? "Admin account activated successfully."
          : "Admin account deactivated successfully.",
        admin: {
          id: admin._id,
          email: admin.email,
          role: admin.role,
          isActive: admin.isActive,
        },
      });
    } catch (error) {
      next(error);
    }
  }
);


// ==========================================
// 404 HANDLER
// ==========================================

app.use((req, res) => {
  return res.status(404).json({
    success: false,
    message: "API route not found.",
  });
});

// ==========================================
// GLOBAL ERROR HANDLER
// ==========================================


app.use((err, req, res, next) => {
  if (res.headersSent) {
    return next(err);
  }

  // Mongoose validation errors
  if (err.name === "ValidationError") {
    return res.status(400).json({
      success: false,
      message: "Validation failed.",
      errors: Object.values(err.errors).map(
        (item) => item.message
      ),
    });
  }

  // Invalid MongoDB ObjectId or data type
  if (err.name === "CastError") {
    return res.status(400).json({
      success: false,
      message: "Invalid data format.",
    });
  }

  // Duplicate MongoDB record
  if (err.code === 11000) {
    return res.status(409).json({
      success: false,
      message: "A record with this value already exists.",
    });
  }

  // MongoDB connection errors
  if (
    err.name === "MongooseServerSelectionError" ||
    err.name === "MongoNetworkError"
  ) {
    console.error("Database connection error:", err.message);

    return res.status(503).json({
      success: false,
      message: "Database service temporarily unavailable.",
    });
  }

  const statusCode =
    Number.isInteger(err.status) &&
    err.status >= 400 &&
    err.status < 600
      ? err.status
      : 500;

  if (statusCode >= 500) {
    console.error("Server error:", err);
  }

  return res.status(statusCode).json({
    success: false,
    message:
      statusCode >= 500
        ? "Internal server error."
        : err.message || "Request failed.",
  });
});


// ==========================================
// SERVER START
// ==========================================

let server;

const startServer = async () => {
  try {
    await mongoose.connect(MONGODB_URI, {
      dbName: "doctor_tracker",
      serverSelectionTimeoutMS: 10000,
    });

    console.log("MongoDB connected successfully.");

    await seedAdmin();

    server = app.listen(PORT, () => {
      console.log(`Doctor Tracker API: http://localhost:${PORT}`);
      console.log(`Environment: ${process.env.NODE_ENV || "development"}`);
    });
  } catch (error) {
    console.error("Server startup failed:", error.message);
    process.exit(1);
  }
};

// ==========================================
// GRACEFUL SHUTDOWN
// ==========================================

let isShuttingDown = false;

const shutdown = async (signal) => {
  if (isShuttingDown) return;

  isShuttingDown = true;
  console.log(`${signal} received. Shutting down...`);

  try {
    if (server) {
      await new Promise((resolve, reject) => {
        server.close((error) => {
          if (error) reject(error);
          else resolve();
        });
      });
    }

    await mongoose.disconnect();

    console.log("Server shut down successfully.");
    process.exit(0);
  } catch (error) {
    console.error("Shutdown failed:", error);
    process.exit(1);
  }
};

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));

process.on("unhandledRejection", (reason) => {
  console.error("Unhandled rejection:", reason);
  shutdown("UNHANDLED_REJECTION");
});

startServer();
