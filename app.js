const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const fs = require("node:fs");
const {
  createHash,
  createHmac,
  createPublicKey,
  randomBytes,
  randomUUID,
  timingSafeEqual,
  verify,
  X509Certificate,
} = require("node:crypto");
const { createDatabase } = require("./db");
const {
  createNetworkGuard,
  isAddressInCidrs,
  parseNetworkProfileCidrs,
  parseCidrs,
} = require("./network");
const { generateTimetable, findFreeSlots, timeFromStart } = require("./services/timetableGenerator");

const MAX_SUBJECT_LENGTH = 80;
const MAX_ROLL_LENGTH = 40;
const MAX_NAME_LENGTH = 100;

function cleanText(value, field, maxLength) {
  if (typeof value !== "string") throw new HttpError(400, `${field} is required`);
  const result = value.trim();
  if (!result) throw new HttpError(400, `${field} is required`);
  if (result.length > maxLength) throw new HttpError(400, `${field} must be ${maxLength} characters or fewer`);
  return result;
}

function cleanOptionalText(value, field, maxLength) {
  if (value === null || value === undefined || value === "") return null;
  if (typeof value !== "string") throw new HttpError(400, `${field} must be a string`);
  const result = value.trim();
  if (result.length > maxLength) throw new HttpError(400, `${field} must be ${maxLength} characters or fewer`);
  return result || null;
}

function isValidIsoDate(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const parsed = new Date(`${value}T00:00:00Z`);
  return !Number.isNaN(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
}

function localDateString(date = new Date()) {
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, "0");
  const day = String(date.getDate()).padStart(2, "0");
  return `${year}-${month}-${day}`;
}

function cleanOptionalCidr(value) {
  const subnetCidr = cleanOptionalText(value, "subnetCidr", 100);
  if (!subnetCidr) return null;
  try {
    parseCidrs([subnetCidr]);
  } catch (error) {
    if (error instanceof Error && error.message.startsWith("Invalid trusted client IPv4 CIDR:")) {
      throw new HttpError(400, "subnetCidr must be a valid IPv4 CIDR");
    }
    throw error;
  }
  return subnetCidr;
}

class HttpError extends Error {
  constructor(status, message, code = null) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function formatPublicKey(publicKey) {
  if (publicKey.includes("BEGIN PUBLIC KEY")) return publicKey;
  const lines = publicKey.match(/.{1,64}/g)?.join("\n") || publicKey;
  return `-----BEGIN PUBLIC KEY-----\n${lines}\n-----END PUBLIC KEY-----`;
}

function derElement(buffer, offset) {
  const tag = buffer[offset];
  if (tag === undefined) throw new Error("Malformed DER value");
  let length = buffer[offset + 1];
  let contentStart = offset + 2;
  if (length & 0x80) {
    const lengthBytes = length & 0x7f;
    if (lengthBytes === 0 || lengthBytes > 4) throw new Error("Malformed DER length");
    length = 0;
    for (let index = 0; index < lengthBytes; index += 1) {
      length = length * 256 + buffer[contentStart + index];
    }
    contentStart += lengthBytes;
  }
  const end = contentStart + length;
  if (end > buffer.length) throw new Error("Truncated DER value");
  return { tag, contentStart, end };
}

function androidAttestationDetails(certificateDer) {
  const oid = Buffer.from([0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x11]);
  const oidOffset = certificateDer.indexOf(oid);
  if (oidOffset < 0) throw new Error("Android key attestation extension is missing");
  let value = derElement(certificateDer, oidOffset + oid.length);
  if (value.tag === 0x01) value = derElement(certificateDer, value.end);
  if (value.tag !== 0x04) throw new Error("Android key attestation extension is malformed");

  const extension = certificateDer.subarray(value.contentStart, value.end);
  const sequence = derElement(extension, 0);
  if (sequence.tag !== 0x30) throw new Error("Android key attestation extension is malformed");
  const fields = [];
  let cursor = sequence.contentStart;
  while (cursor < sequence.end) {
    const field = derElement(extension, cursor);
    fields.push(field);
    cursor = field.end;
  }
  if (fields.length < 5 || fields[1].tag !== 0x0a || fields[4].tag !== 0x04) {
    throw new Error("Android key attestation fields are malformed");
  }
  return {
    securityLevel: extension[fields[1].contentStart],
    challenge: extension.subarray(fields[4].contentStart, fields[4].end),
  };
}

function verifyAndroidAttestation(attestationChain, publicKey, enrollToken, rootsFile) {
  if (!rootsFile) throw new HttpError(503, "Android attestation roots are not configured.");
  if (!Array.isArray(attestationChain) || attestationChain.length === 0 || attestationChain.length > 8) {
    throw new HttpError(400, "A hardware-backed Android attestation certificate chain is required.");
  }
  try {
    const certificates = attestationChain.map((encoded) => {
      if (typeof encoded !== "string" || encoded.length > 10000) throw new Error("Invalid attestation certificate");
      const der = Buffer.from(encoded, "base64");
      if (der.length === 0 || der.toString("base64") !== encoded) throw new Error("Invalid attestation certificate");
      return new X509Certificate(der);
    });
    const trustedRoots = fs.readFileSync(rootsFile, "utf8")
      .match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || [];
    if (trustedRoots.length === 0) throw new Error("No Android attestation roots found");
    const rootCertificates = trustedRoots.map((pem) => new X509Certificate(pem));
    const now = Date.now();
    for (const certificate of certificates) {
      if (Date.parse(certificate.validFrom) > now || Date.parse(certificate.validTo) < now) {
        throw new Error("Attestation certificate is outside its validity period");
      }
    }
    for (let index = 0; index < certificates.length - 1; index += 1) {
      const certificate = certificates[index];
      const issuer = certificates[index + 1];
      if (certificate.issuer !== issuer.subject || !certificate.verify(issuer.publicKey)) {
        throw new Error("Attestation certificate chain is invalid");
      }
    }
    const lastCertificate = certificates[certificates.length - 1];
    const rootTrusted = rootCertificates.some((root) =>
      lastCertificate.fingerprint256 === root.fingerprint256 ||
      (lastCertificate.issuer === root.subject && lastCertificate.verify(root.publicKey)),
    );
    if (!rootTrusted) throw new Error("Attestation chain is not anchored to a configured Android root");
    const leafKey = certificates[0].publicKey.export({ type: "spki", format: "der" });
    const suppliedKey = createPublicKey(formatPublicKey(publicKey)).export({ type: "spki", format: "der" });
    if (!leafKey.equals(suppliedKey)) throw new Error("Attestation key does not match the submitted public key");
    const details = androidAttestationDetails(certificates[0].raw);
    if (details.securityLevel !== 1 && details.securityLevel !== 2) {
      throw new Error("Attested key is not protected by a hardware TEE or StrongBox");
    }
    const expectedChallenge = Buffer.from(enrollToken, "hex");
    if (!details.challenge.equals(expectedChallenge)) throw new Error("Attestation challenge does not match the enrollment token");
  } catch (error) {
    if (error instanceof HttpError) throw error;
    throw new HttpError(400, `StrongBox attestation verification failed: ${error.message}`, "ATTESTATION_FAILED");
  }
}

function createApp({
  database,
  trustedClientCidrs = process.env.TRUSTED_CLIENT_CIDRS
    ? process.env.TRUSTED_CLIENT_CIDRS.split(",").map((value) => value.trim()).filter(Boolean)
    : null,
  networkProfileCidrs = parseNetworkProfileCidrs(process.env.NETWORK_PROFILE_CIDRS || ""),
  getClientAddress,
  jwtSecret = process.env.JWT_SECRET,
  bindingSecret = process.env.BINDING_SECRET,
  bootstrapAdmin = null,
  publicServerUrl = process.env.PUBLIC_SERVER_URL,
  verifyDeviceAttestation = verifyAndroidAttestation,
  beaconServiceUuid = process.env.BEACON_SERVICE_UUID || "a8f4c631-5b28-4a2e-b6e5-5a6c1b34d901",
} = {}) {
  const db = database || createDatabase();
  const app = express();
  const clientAddress = getClientAddress || ((req) => req.socket.remoteAddress);
  const profileCidrs = Array.from(networkProfileCidrs.values()).flatMap((profile) => profile.cidrs);
  if (typeof jwtSecret !== "string" || jwtSecret.length < 32) {
    throw new Error("JWT_SECRET must be configured with at least 32 characters.");
  }
  if (typeof bindingSecret !== "string" || bindingSecret.length < 32) {
    throw new Error("BINDING_SECRET must be configured with at least 32 characters.");
  }
  if (!Array.isArray(trustedClientCidrs) || trustedClientCidrs.length === 0) {
    throw new Error("TRUSTED_CLIENT_CIDRS must explicitly list the allowed classroom/server IPv4 networks.");
  }
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(beaconServiceUuid)) {
    throw new Error("BEACON_SERVICE_UUID must be a valid UUID.");
  }

  const existingAdmin = db.prepare("SELECT id FROM users WHERE role = 'ADMIN' LIMIT 1").get();
  if (!existingAdmin && (bootstrapAdmin || process.env.BOOTSTRAP_ADMIN_PASSWORD)) {
    const adminId = `usr_${randomUUID()}`;
    const email = (bootstrapAdmin?.email || process.env.BOOTSTRAP_ADMIN_EMAIL || "").trim().toLowerCase();
    const password = bootstrapAdmin?.password || process.env.BOOTSTRAP_ADMIN_PASSWORD;
    if (!email || !password) throw new Error("Set BOOTSTRAP_ADMIN_EMAIL and BOOTSTRAP_ADMIN_PASSWORD to create the initial administrator.");
    db.prepare(`
      INSERT INTO users (id, staff_id, email, name, password_hash, role, active, created_at)
      VALUES (?, ?, ?, ?, ?, 'ADMIN', 1, ?)
    `).run(adminId, "ADMIN001", email, "System Administrator", bcrypt.hashSync(password, 12), new Date().toISOString());
  } else if (!existingAdmin) {
    throw new Error("No administrator exists. Configure BOOTSTRAP_ADMIN_EMAIL and BOOTSTRAP_ADMIN_PASSWORD for initial setup.");
  }

  function audit(actorId, action, targetType, targetId, reason = null, oldValue = null, newValue = null) {
    db.prepare(`
      INSERT INTO audit_logs (id, actor_id, action, target_type, target_id, reason, old_value, new_value, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(`aud_${randomUUID()}`, actorId || null, action, targetType || null, targetId || null, reason, oldValue, newValue, new Date().toISOString());
  }

  function getCalendarException(date) {
    return db.prepare(`
      SELECT id, name, type, start_date, end_date
      FROM holidays
      WHERE start_date <= ? AND end_date >= ?
      ORDER BY type = 'HOLIDAY' DESC
      LIMIT 1
    `).get(date, date);
  }

  function isStudentEnrolledInSession(studentId, session) {
    const student = db.prepare("SELECT class_id FROM students WHERE id = ? AND active = 1").get(studentId);
    if (!student) return false;
    if (session.class_id && student.class_id === session.class_id) return true;
    if (!session.batch_id) return false;
    return Boolean(db.prepare(`
      SELECT 1 FROM enrollments
      WHERE student_id = ? AND batch_id = ?
        AND (subject_id IS NULL OR subject_id = ?)
      LIMIT 1
    `).get(studentId, session.batch_id, session.subject_id));
  }

  function rotatingBackupPin(sessionId, epoch = Math.floor(Date.now() / 30_000)) {
    const digest = createHmac("sha256", bindingSecret).update(`${sessionId}:${epoch}`).digest();
    return String(digest.readUInt32BE(0) % 1_000_000).padStart(6, "0");
  }

  function attendanceStatus(attendance, session, currentTime = Date.now()) {
    if (attendance?.override_status) return attendance.override_status;
    if (attendance?.technical_failure) return "TECHNICAL_FAILURE";
    if (attendance?.verification_method === "PIN") return "PRESENT";
    const finalized = session.status === "FINALIZED" || currentTime > Date.parse(session.planned_end_at);
    if (attendance?.start_at && attendance?.end_at) return "PRESENT";
    if (finalized && attendance?.start_at) return "START_ONLY";
    if (finalized && attendance?.end_at) return "END_ONLY";
    if (finalized) return "ABSENT";
    return "PENDING";
  }

  function recordTechnicalFailure(session, student, device, sourceIp, action = "TECHNICAL_ATTENDANCE_FAILURE") {
    const now = new Date().toISOString();
    db.prepare(`
      INSERT INTO lecture_attendance
        (id, session_id, student_id, technical_failure, final_status, source_ip, updated_at)
      VALUES (?, ?, ?, 1, 'TECHNICAL_FAILURE', ?, ?)
      ON CONFLICT(session_id, student_id) DO UPDATE SET
        technical_failure = 1, final_status = 'TECHNICAL_FAILURE', source_ip = excluded.source_ip,
        updated_at = excluded.updated_at
    `).run(`lat_${randomUUID()}`, session.id, student.id, sourceIp, now);
    audit(null, action, "DEVICE", device?.id || null);
  }

  function getLectureRoster(session) {
    const roster = db.prepare(`
      SELECT s.id AS student_id, s.roll_no, s.name, s.enrollment_status,
             d.status AS device_status, a.start_at, a.end_at, a.final_status,
             a.technical_failure, a.override_status, a.override_reason,
             a.overridden_by, a.overridden_at, a.ip_verified, a.hash_verified,
             a.signature_verified, a.verification_method, a.updated_at
      FROM students s
      LEFT JOIN devices d ON d.student_id = s.id
      LEFT JOIN lecture_attendance a ON a.student_id = s.id AND a.session_id = ?
      WHERE s.active = 1 AND (
        (? IS NOT NULL AND s.class_id = ?)
        OR (? IS NOT NULL AND EXISTS (
          SELECT 1 FROM enrollments e
          WHERE e.student_id = s.id AND e.batch_id = ?
            AND (e.subject_id IS NULL OR e.subject_id = ?)
        ))
      )
      ORDER BY s.roll_no
    `).all(session.id, session.class_id, session.class_id, session.batch_id, session.batch_id, session.subject_id).map((row) => {
      const status = attendanceStatus(row, session);
      if (row.final_status !== status) {
        db.prepare(`
          UPDATE lecture_attendance SET final_status = ?
          WHERE session_id = ? AND student_id = ?
        `).run(status, session.id, row.student_id);
      }
      return {
        studentId: row.student_id,
        rollNo: row.roll_no,
        name: row.name,
        enrollmentStatus: row.enrollment_status,
        deviceStatus: row.device_status || "NOT_LINKED",
        startAt: row.start_at,
        endAt: row.end_at,
        status,
        overrideReason: row.override_reason,
        overriddenAt: row.overridden_at,
        ipVerified: Boolean(row.ip_verified),
        hashVerified: Boolean(row.hash_verified),
        signatureVerified: Boolean(row.signature_verified),
        verificationMethod: row.verification_method || "DEVICE",
        updatedAt: row.updated_at,
      };
    });
    return roster;
  }

  function getOwnedLectureSession(sessionId, user) {
    const session = db.prepare("SELECT * FROM lecture_sessions WHERE id = ?").get(sessionId);
    if (!session) throw new HttpError(404, "Lecture session not found");
    if (user.role !== "ADMIN" && session.teacher_id !== user.user_id) {
      throw new HttpError(404, "Lecture session not found");
    }
    return session;
  }

  function rotatingBeaconTokens(room, epoch = Math.floor(Date.now() / 30_000)) {
    if (!room?.ble_secret) throw new HttpError(503, "BLE beacon verification is not configured for this classroom.");
    return [epoch, epoch - 1].map((period) =>
      createHmac("sha256", room.ble_secret).update(`${room.id}:${period}`).digest("hex").slice(0, 24),
    );
  }

  function verifyBeaconToken(room, token) {
    if (typeof token !== "string" || !/^[a-f0-9]{24}$/i.test(token)) return false;
    return rotatingBeaconTokens(room).some((expected) => {
      const received = Buffer.from(token, "hex");
      const candidate = Buffer.from(expected, "hex");
      return received.length === candidate.length && timingSafeEqual(received, candidate);
    });
  }

  function authenticate(req, res, next) {
    const authorization = req.get("authorization") || "";
    const token = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
    if (!token) return res.status(401).json({ error: "Authentication required" });
    try {
      req.user = jwt.verify(token, jwtSecret);
      const user = db.prepare("SELECT id, staff_id, email, name, role, active FROM users WHERE id = ?").get(req.user.user_id);
      if (!user || !user.active) return res.status(401).json({ error: "Account is unavailable" });
      req.user = { user_id: user.id, staff_id: user.staff_id, email: user.email, name: user.name, role: user.role };
      next();
    } catch {
      res.status(401).json({ error: "Invalid or expired authentication token" });
    }
  }

  function requireRole(...roles) {
    return (req, res, next) => {
      if (!roles.includes(req.user.role)) return res.status(403).json({ error: "Insufficient permissions" });
      next();
    };
  }

  app.disable("x-powered-by");
  app.use(helmet({ crossOriginResourcePolicy: false }));
  app.use(createNetworkGuard({
    trustedClientCidrs: [...new Set([...trustedClientCidrs, ...profileCidrs])],
    getClientAddress: clientAddress,
  }));
  app.use(cors({
    origin(origin, callback) {
      if (!origin) return callback(null, true);
      const configured = (process.env.CORS_ORIGINS || "")
        .split(",")
        .map((value) => value.trim())
        .filter(Boolean);
      callback(null, configured.includes(origin));
    },
  }));
  app.use(express.json({ limit: "32kb" }));

  app.post("/api/devices/enroll-by-qr", (req, res, next) => {
    try {
      const studentId = cleanText(req.body?.student_id ?? req.body?.studentId, "student_id", 100);
      const enrollToken = cleanText(req.body?.enroll_token ?? req.body?.enrollToken, "enroll_token", 200);
      const publicKey = cleanText(req.body?.publicKey, "publicKey", 10000);
      const model = (req.body?.model || "Unknown Android device").toString().trim().slice(0, 100);
      const attestationChain = req.body?.attestationChain;
      const tokenHash = createHash("sha256").update(enrollToken).digest("hex");
      const token = db.prepare(`
        SELECT * FROM enroll_tokens
        WHERE student_id = ? AND token_hash = ? AND consumed_at IS NULL
      `).get(studentId, tokenHash);
      if (!token || token.expires_at <= new Date().toISOString()) {
        throw new HttpError(400, "QR token is invalid or expired");
      }
      const student = db.prepare("SELECT * FROM students WHERE id = ? AND active = 1").get(studentId);
      if (!student) throw new HttpError(404, "Student not found");
      verifyDeviceAttestation(attestationChain, publicKey, enrollToken, process.env.ANDROID_ATTESTATION_ROOTS_FILE);

      const bindingHash = createHmac("sha256", bindingSecret)
        .update(`${studentId}:${publicKey}`)
        .digest("hex");
      const now = new Date().toISOString();
      const existing = db.prepare("SELECT id FROM devices WHERE student_id = ?").get(studentId);
      if (existing) {
        db.prepare(`
          UPDATE devices
          SET public_key = ?, binding_hash = ?, key_attestation_verified = 1, model = ?, status = 'PENDING',
              approved_by = NULL, approved_at = NULL, revoked_at = NULL, created_at = ?
          WHERE id = ?
        `).run(publicKey, bindingHash, model, now, existing.id);
      } else {
        db.prepare(`
          INSERT INTO devices
            (id, student_id, public_key, binding_hash, key_attestation_verified, model, status, approved_by, approved_at, revoked_at, created_at)
          VALUES (?, ?, ?, ?, 1, ?, 'PENDING', NULL, NULL, NULL, ?)
        `).run(`dev_${randomUUID()}`, studentId, publicKey, bindingHash, model, now);
      }
      db.prepare("UPDATE enroll_tokens SET consumed_at = ? WHERE id = ?").run(now, token.id);
      db.prepare("UPDATE students SET enrollment_status = 'PENDING' WHERE id = ?").run(studentId);
      audit(token.issued_by, existing ? "RESET_DEVICE_HASH" : "ENROLL_DEVICE", "STUDENT", studentId, null, null, bindingHash);
      const device = db.prepare("SELECT id, status FROM devices WHERE student_id = ?").get(studentId);
      res.status(201).json({
        deviceId: device.id,
        studentId,
        rollNo: student.roll_no,
        name: student.name,
        bindingHash,
        status: "PENDING",
      });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/attendance/nonce", (req, res, next) => {
    try {
      const studentId = cleanText(req.query.studentId, "studentId", 100);
      const bindingHash = cleanText(req.query.bindingHash, "bindingHash", 100);
      const device = db.prepare("SELECT * FROM devices WHERE student_id = ?").get(studentId);
      if (device?.status === "REVOKED") {
        audit(null, "REVOKED_DEVICE_NONCE_ATTEMPT", "DEVICE", device.id);
        throw new HttpError(403, "Device has been revoked", "DEVICE_REVOKED");
      }
      if (!device || device.status !== "APPROVED") {
        throw new HttpError(403, "Device is not approved or its binding is invalid");
      }
      if (device.binding_hash !== bindingHash) {
        audit(null, "HASH_MISMATCH_NONCE_ATTEMPT", "DEVICE", device.id);
        throw new HttpError(403, "Device binding hash does not match", "HASH_MISMATCH");
      }
      const nonce = randomBytes(32).toString("hex");
      const now = new Date();
      db.prepare(`
        INSERT INTO attendance_nonces (nonce, student_id, expires_at, consumed_at, created_at)
        VALUES (?, ?, ?, NULL, ?)
      `).run(nonce, studentId, new Date(now.getTime() + 30 * 1000).toISOString(), now.toISOString());
      res.json({ nonce, expiresAt: new Date(now.getTime() + 30 * 1000).toISOString() });
    } catch (error) {
      next(error);
    }
  });

  function submitCheckpoint(checkpoint) {
    return (req, res, next) => {
    try {
      const sessionId = cleanText(req.body?.sessionId, "sessionId", 100);
      const studentId = cleanText(req.body?.studentId, "studentId", 100);
      const bindingHash = cleanText(req.body?.bindingHash, "bindingHash", 100);
      const nonce = cleanText(req.body?.nonce, "nonce", 100);
      const signature = cleanText(req.body?.signature, "signature", 20000);
      const beaconToken = req.body?.beaconToken ? cleanText(req.body.beaconToken, "beaconToken", 100) : null;

      const device = db.prepare("SELECT * FROM devices WHERE student_id = ?").get(studentId);
      const nonceRow = db.prepare("SELECT * FROM attendance_nonces WHERE nonce = ? AND student_id = ?").get(nonce, studentId);
      const currentTime = new Date();
      const session = db.prepare("SELECT * FROM lecture_sessions WHERE id = ?").get(sessionId);
      if (!session || session.status === "CANCELLED" || session.status === "FINALIZED") {
        throw new HttpError(400, "Attendance session is closed");
      }
      const student = db.prepare("SELECT * FROM students WHERE id = ? AND active = 1").get(studentId);
      if (!student || !isStudentEnrolledInSession(studentId, session)) throw new HttpError(403, "Student is not enrolled in this class");
      const sourceIp = clientAddress(req) || "";

      if (device?.status === "REVOKED") {
        if (nonceRow && !nonceRow.consumed_at) {
          recordTechnicalFailure(session, student, device, sourceIp, "DEVICE_REVOKED_ATTENDANCE_ATTEMPT");
        } else {
          audit(null, "DEVICE_REVOKED_ATTENDANCE_ATTEMPT", "DEVICE", device.id);
        }
        throw new HttpError(403, "Device has been revoked", "DEVICE_REVOKED");
      }
      if (!device || device.status !== "APPROVED") throw new HttpError(403, "Device is not approved");
      if (!nonceRow || nonceRow.expires_at <= currentTime.toISOString()) {
        throw new HttpError(400, "Nonce is invalid or expired");
      }
      if (nonceRow.consumed_at) {
        recordTechnicalFailure(session, student, device, sourceIp, "ATTENDANCE_NONCE_REPLAY");
        throw new HttpError(400, "Nonce has already been used", "NONCE_REPLAYED");
      }
      if (device.binding_hash !== bindingHash) {
        recordTechnicalFailure(session, student, device, sourceIp, "HASH_MISMATCH");
        throw new HttpError(403, "Device binding hash does not match", "HASH_MISMATCH");
      }

      const expectedHash = createHmac("sha256", bindingSecret)
        .update(`${studentId}:${device.public_key}`)
        .digest("hex");
      if (bindingHash !== expectedHash) {
        recordTechnicalFailure(session, student, device, sourceIp, "HASH_MISMATCH");
        throw new HttpError(403, "Device binding hash does not match", "HASH_MISMATCH");
      }
      const checkpointTime = currentTime.getTime();
      const windowStart = checkpoint === "START"
        ? Date.parse(session.started_at)
        : Date.parse(session.end_window_start);
      const windowEnd = checkpoint === "START"
        ? Date.parse(session.start_window_end)
        : Date.parse(session.planned_end_at);
      if (checkpointTime < windowStart || checkpointTime > windowEnd) {
        throw new HttpError(403, `${checkpoint} checkpoint is outside its attendance window`, "CHECKPOINT_WINDOW_CLOSED");
      }
      const room = db.prepare("SELECT * FROM classrooms WHERE id = ?").get(session.room_id);
      if (room?.ble_secret && !verifyBeaconToken(room, beaconToken)) {
        if (beaconToken) {
          throw new HttpError(403, "The classroom BLE beacon token is invalid", "BEACON_VERIFICATION_FAILED");
        }
        // BLE is optional for devices that cannot scan; network, signature, and binding checks remain mandatory.
      }
      const payload = beaconToken
        ? `${nonce}:${sessionId}:${checkpoint}:${beaconToken}`
        : `${nonce}:${sessionId}:${checkpoint}`;
      const signatureValid = verify(
        "sha256",
        Buffer.from(payload),
        formatPublicKey(device.public_key),
        Buffer.from(signature, "base64"),
      );
      if (!signatureValid) {
        recordTechnicalFailure(session, student, device, sourceIp, "SIGNATURE_MISMATCH");
        throw new HttpError(403, "Invalid device signature", "TECHNICAL_FAILURE");
      }

      if (room?.subnet_cidr) {
        const profileRanges = parseCidrs([room.subnet_cidr]);
        if (!isAddressInCidrs(sourceIp, profileRanges)) {
          throw new HttpError(403, "Check-in must come from the classroom network");
        }
      }

      const timestamp = currentTime.toISOString();
      db.prepare("UPDATE attendance_nonces SET consumed_at = ? WHERE nonce = ?").run(timestamp, nonce);
      const checkpointColumn = checkpoint === "START" ? "start_at" : "end_at";
      db.prepare(`
        INSERT INTO lecture_attendance
          (id, session_id, student_id, ${checkpointColumn}, ip_verified, hash_verified,
           signature_verified, final_status, source_ip, updated_at)
        VALUES (?, ?, ?, ?, 1, 1, 1, 'PENDING', ?, ?)
        ON CONFLICT(session_id, student_id) DO UPDATE SET
          ${checkpointColumn} = COALESCE(lecture_attendance.${checkpointColumn}, excluded.${checkpointColumn}),
          ip_verified = 1, hash_verified = 1, signature_verified = 1,
          source_ip = excluded.source_ip, updated_at = excluded.updated_at
      `).run(`lat_${randomUUID()}`, sessionId, studentId, timestamp, sourceIp, timestamp);
      res.status(201).json({ ok: true, studentId, sessionId, checkpoint, timestamp });
    } catch (error) {
      next(error);
    }
    };
  }

  app.post("/api/attendance/start", submitCheckpoint("START"));
  app.post("/api/attendance/end", submitCheckpoint("END"));

  app.post("/api/attendance/mark", (req, res, next) => {
    try {
      const sessionId = cleanText(req.body?.sessionId, "sessionId", 100);
      const studentId = cleanText(req.body?.studentId, "studentId", 100);
      const pin = cleanText(req.body?.pin, "pin", 6);
      if (!/^\d{6}$/.test(pin)) throw new HttpError(400, "pin must be a six-digit code");
      const session = db.prepare("SELECT * FROM lecture_sessions WHERE id = ?").get(sessionId);
      if (!session || session.status === "FINALIZED" || session.status === "CANCELLED" ||
          Date.parse(session.planned_end_at) < Date.now()) {
        throw new HttpError(400, "Attendance session is closed");
      }
      if (!isStudentEnrolledInSession(studentId, session)) {
        throw new HttpError(403, "Student is not enrolled in this session");
      }
      const sourceIp = clientAddress(req) || "unknown";
      const now = new Date();
      db.prepare("DELETE FROM attendance_pin_attempts WHERE attempted_at < ?")
        .run(new Date(now.getTime() - 5 * 60_000).toISOString());
      const attempts = db.prepare(`
        SELECT COUNT(*) AS count FROM attendance_pin_attempts
        WHERE session_id = ? AND student_id = ? AND attempted_at >= ?
      `).get(sessionId, studentId, new Date(now.getTime() - 30_000).toISOString()).count;
      if (attempts >= 5) throw new HttpError(429, "Too many PIN attempts. Wait for the next code.");
      db.prepare("INSERT INTO attendance_pin_attempts (session_id,source_ip,student_id,attempted_at) VALUES (?,?,?,?)")
        .run(sessionId, sourceIp, studentId, now.toISOString());
      const expected = Buffer.from(rotatingBackupPin(sessionId));
      const received = Buffer.from(pin);
      if (expected.length !== received.length || !timingSafeEqual(expected, received)) {
        throw new HttpError(403, "Backup PIN is invalid or expired", "INVALID_BACKUP_PIN");
      }
      const timestamp = now.toISOString();
      db.prepare(`
        INSERT INTO lecture_attendance
          (id,session_id,student_id,final_status,verification_method,source_ip,updated_at)
        VALUES (?, ?, ?, 'PRESENT', 'PIN', ?, ?)
        ON CONFLICT(session_id,student_id) DO UPDATE SET
          final_status='PRESENT', verification_method='PIN', source_ip=excluded.source_ip,
          updated_at=excluded.updated_at
      `).run(`lat_${randomUUID()}`, sessionId, studentId, sourceIp, timestamp);
      audit(null, "ATTENDANCE_PIN_CHECKIN", "STUDENT", studentId, null, null, sessionId);
      res.status(201).json({ ok: true, sessionId, studentId, status: "PRESENT", verificationMethod: "PIN", timestamp });
    } catch (error) {
      next(error);
    }
  });

  app.post("/api/auth/login", (req, res, next) => {
    try {
      const email = cleanText(req.body?.email, "email", 160).toLowerCase();
      const password = cleanText(req.body?.password, "password", 200);
      const user = db.prepare("SELECT * FROM users WHERE email = ?").get(email);
      if (!user || !user.active || !bcrypt.compareSync(password, user.password_hash)) {
        throw new HttpError(401, "Invalid email or password");
      }
      const token = jwt.sign(
        { user_id: user.id, role: user.role, name: user.name },
        jwtSecret,
        { expiresIn: process.env.JWT_EXPIRES_IN || "8h" },
      );
      audit(user.id, "LOGIN", "USER", user.id);
      res.json({
        token,
        user: { id: user.id, staffId: user.staff_id, email: user.email, name: user.name, role: user.role },
      });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/auth/me", authenticate, (req, res) => {
    res.json({ user: req.user });
  });

  app.post("/api/admin/teachers", authenticate, requireRole("ADMIN"), (req, res, next) => {
    try {
      const staffId = cleanText(req.body?.staffId, "staffId", 40).toUpperCase();
      const email = cleanText(req.body?.email, "email", 160).toLowerCase();
      const name = cleanText(req.body?.name, "name", MAX_NAME_LENGTH);
      const password = cleanText(req.body?.password, "password", 200);
      if (db.prepare("SELECT id FROM users WHERE email = ? OR staff_id = ?").get(email, staffId)) {
        throw new HttpError(409, "A teacher with that email or staff ID already exists");
      }
      const id = `usr_${randomUUID()}`;
      db.prepare(`
        INSERT INTO users (id, staff_id, email, name, password_hash, role, active, created_at)
        VALUES (?, ?, ?, ?, ?, 'TEACHER', 1, ?)
      `).run(id, staffId, email, name, bcrypt.hashSync(password, 12), new Date().toISOString());
      audit(req.user.user_id, "CREATE_TEACHER", "USER", id);
      res.status(201).json({ id, staffId, email, name, role: "TEACHER", active: true });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/admin/teachers", authenticate, requireRole("ADMIN"), (_req, res) => {
    const teachers = db.prepare(`
      SELECT id, staff_id, email, name, role, active, created_at
      FROM users WHERE role = 'TEACHER' ORDER BY name
    `).all().map((row) => ({
      id: row.id, staffId: row.staff_id, email: row.email, name: row.name,
      role: row.role, active: Boolean(row.active), createdAt: row.created_at,
    }));
    res.json({ teachers });
  });

  app.patch("/api/admin/teachers/:id", authenticate, requireRole("ADMIN"), (req, res, next) => {
    try {
      const teacher = db.prepare("SELECT * FROM users WHERE id = ? AND role = 'TEACHER'").get(req.params.id);
      if (!teacher) throw new HttpError(404, "Teacher not found");
      const updates = {};
      if (req.body?.staffId !== undefined) {
        const staffId = cleanText(req.body.staffId, "staffId", 40).toUpperCase();
        const duplicate = db.prepare("SELECT id FROM users WHERE staff_id = ? AND id != ?").get(staffId, teacher.id);
        if (duplicate) throw new HttpError(409, "A teacher with that staff ID already exists");
        updates.staff_id = staffId;
      }
      if (req.body?.name !== undefined) updates.name = cleanText(req.body.name, "name", MAX_NAME_LENGTH);
      if (req.body?.email !== undefined) {
        const email = cleanText(req.body.email, "email", 160).toLowerCase();
        const duplicate = db.prepare("SELECT id FROM users WHERE email = ? AND id != ?").get(email, teacher.id);
        if (duplicate) throw new HttpError(409, "A teacher with that email already exists");
        updates.email = email;
      }
      if (req.body?.active !== undefined) {
        if (typeof req.body.active !== "boolean") throw new HttpError(400, "active must be a boolean");
        updates.active = req.body.active ? 1 : 0;
      }
      const resetPassword = req.body?.password !== undefined && req.body.password !== "";
      if (resetPassword) {
        const password = cleanText(req.body.password, "password", 200);
        if (password.length < 8) throw new HttpError(400, "password must be at least 8 characters");
        updates.password_hash = bcrypt.hashSync(password, 12);
      }
      if (Object.keys(updates).length === 0) throw new HttpError(400, "Provide at least one teacher field to update");
      const assignments = Object.keys(updates);
      db.prepare(`UPDATE users SET ${assignments.map((field) => `${field} = ?`).join(", ")} WHERE id = ?`)
        .run(...assignments.map((field) => updates[field]), teacher.id);
      const changedFields = assignments.filter((field) => field !== "password_hash");
      if (changedFields.length) {
        const oldValues = Object.fromEntries(changedFields.map((field) => [field, teacher[field]]));
        const newValues = Object.fromEntries(changedFields.map((field) => [field, updates[field]]));
        if (changedFields.length === 1 && changedFields[0] === "active") {
          audit(req.user.user_id, "UPDATE_TEACHER_STATUS", "USER", teacher.id, null, String(Boolean(teacher.active)), String(Boolean(updates.active)));
        } else {
          audit(req.user.user_id, "UPDATE_TEACHER", "USER", teacher.id, null, JSON.stringify(oldValues), JSON.stringify(newValues));
        }
      }
      if (resetPassword) {
        audit(req.user.user_id, "RESET_TEACHER_PASSWORD", "USER", teacher.id);
      }
      res.json({ ok: true });
    } catch (error) {
      next(error);
    }
  });

  app.patch("/api/admin/rooms/:id", authenticate, requireRole("ADMIN"), (req, res, next) => {
    try {
      const room = db.prepare("SELECT * FROM classrooms WHERE id = ?").get(req.params.id);
      if (!room) throw new HttpError(404, "Classroom not found");
      const updates = {};
      if (req.body?.roomCode !== undefined) {
        const roomCode = cleanText(req.body.roomCode, "roomCode", 40).toUpperCase();
        const duplicate = db.prepare("SELECT id FROM classrooms WHERE room_code = ? AND id != ?").get(roomCode, room.id);
        if (duplicate) throw new HttpError(409, "A classroom with that room code already exists");
        updates.room_code = roomCode;
      }
      if (req.body?.building !== undefined) updates.building = cleanOptionalText(req.body.building, "building", 100);
      if (req.body?.floor !== undefined) updates.floor = cleanOptionalText(req.body.floor, "floor", 40);
      if (req.body?.subnetCidr !== undefined) updates.subnet_cidr = cleanOptionalCidr(req.body.subnetCidr);
      if (req.body?.networkProfile !== undefined) updates.network_profile = cleanOptionalText(req.body.networkProfile, "networkProfile", 100);
      if (req.body?.active !== undefined) {
        if (typeof req.body.active !== "boolean") throw new HttpError(400, "active must be a boolean");
        updates.active = req.body.active ? 1 : 0;
      }
      if (req.body?.clearBleSecret !== undefined && typeof req.body.clearBleSecret !== "boolean") {
        throw new HttpError(400, "clearBleSecret must be a boolean");
      }
      const setBleSecret = req.body?.bleSecret !== undefined && req.body.bleSecret !== "";
      if (setBleSecret && req.body?.clearBleSecret) throw new HttpError(400, "Set or clear the beacon secret, not both");
      if (setBleSecret) {
        const bleSecret = cleanText(req.body.bleSecret, "bleSecret", 200);
        if (bleSecret.length < 32) throw new HttpError(400, "bleSecret must contain at least 32 characters");
        updates.ble_secret = bleSecret;
      } else if (req.body?.clearBleSecret) {
        updates.ble_secret = null;
      }
      if (Object.keys(updates).length === 0) throw new HttpError(400, "Provide at least one classroom field to update");
      const assignments = Object.keys(updates);
      db.prepare(`UPDATE classrooms SET ${assignments.map((field) => `${field} = ?`).join(", ")} WHERE id = ?`)
        .run(...assignments.map((field) => updates[field]), room.id);
      const changedFields = assignments.filter((field) => field !== "ble_secret");
      const oldValues = Object.fromEntries(changedFields.map((field) => [field, room[field]]));
      const newValues = Object.fromEntries(changedFields.map((field) => [field, updates[field]]));
      audit(req.user.user_id, "UPDATE_CLASSROOM", "ROOM", room.id, null, JSON.stringify(oldValues), JSON.stringify(newValues));
      if (assignments.includes("ble_secret")) {
        audit(req.user.user_id, updates.ble_secret ? "UPDATE_CLASSROOM_BEACON_SECRET" : "CLEAR_CLASSROOM_BEACON_SECRET", "ROOM", room.id);
      }
      res.json({ ok: true });
    } catch (error) {
      next(error);
    }
  });

  app.patch("/api/admin/classes/:id", authenticate, requireRole("ADMIN"), (req, res, next) => {
    try {
      const classRow = db.prepare("SELECT * FROM classes WHERE id = ?").get(req.params.id);
      if (!classRow) throw new HttpError(404, "Class not found");
      const updates = {};
      if (req.body?.name !== undefined) updates.name = cleanText(req.body.name, "name", 100);
      if (req.body?.subject !== undefined) updates.subject = cleanText(req.body.subject, "subject", MAX_SUBJECT_LENGTH);
      if (req.body?.teacherId !== undefined) {
        const teacherId = cleanText(req.body.teacherId, "teacherId", 100);
        const validTeacher = db.prepare("SELECT id FROM users WHERE id = ? AND role = 'TEACHER' AND active = 1").get(teacherId);
        if (teacherId !== classRow.teacher_id && !validTeacher) {
          throw new HttpError(400, "teacherId must identify an active teacher");
        }
        updates.teacher_id = teacherId;
      }
      if (req.body?.roomId !== undefined) {
        const roomId = req.body.roomId === null || req.body.roomId === ""
          ? null
          : cleanText(req.body.roomId, "roomId", 100);
        if (roomId && !db.prepare("SELECT id FROM classrooms WHERE id = ?").get(roomId)) {
          throw new HttpError(400, "roomId is invalid");
        }
        updates.room_id = roomId;
      }
      if (req.body?.active !== undefined) {
        if (typeof req.body.active !== "boolean") throw new HttpError(400, "active must be a boolean");
        updates.active = req.body.active ? 1 : 0;
      }
      if (Object.keys(updates).length === 0) throw new HttpError(400, "Provide at least one class field to update");
      const assignments = Object.keys(updates);
      db.prepare(`UPDATE classes SET ${assignments.map((field) => `${field} = ?`).join(", ")} WHERE id = ?`)
        .run(...assignments.map((field) => updates[field]), classRow.id);
      const oldValues = Object.fromEntries(assignments.map((field) => [field, classRow[field]]));
      const newValues = Object.fromEntries(assignments.map((field) => [field, updates[field]]));
      audit(req.user.user_id, "UPDATE_CLASS", "CLASS", classRow.id, null, JSON.stringify(oldValues), JSON.stringify(newValues));
      res.json({ ok: true });
    } catch (error) {
      next(error);
    }
  });

  app.patch("/api/admin/students/:id", authenticate, requireRole("ADMIN"), (req, res, next) => {
    try {
      const student = db.prepare("SELECT * FROM students WHERE id = ?").get(req.params.id);
      if (!student) throw new HttpError(404, "Student not found");
      const updates = {};
      if (req.body?.rollNo !== undefined) {
        const rollNo = cleanText(req.body.rollNo, "rollNo", MAX_ROLL_LENGTH).toUpperCase();
        const duplicate = db.prepare("SELECT id FROM students WHERE roll_no = ? AND id != ?").get(rollNo, student.id);
        if (duplicate) throw new HttpError(409, "A student with that roll number already exists");
        updates.roll_no = rollNo;
      }
      if (req.body?.name !== undefined) updates.name = cleanText(req.body.name, "name", MAX_NAME_LENGTH);
      if (req.body?.classId !== undefined) {
        const classId = req.body.classId === null || req.body.classId === ""
          ? null
          : cleanText(req.body.classId, "classId", 100);
        if (classId && !db.prepare("SELECT id FROM classes WHERE id = ?").get(classId)) {
          throw new HttpError(400, "classId is invalid");
        }
        updates.class_id = classId;
      }
      if (req.body?.active !== undefined) {
        if (typeof req.body.active !== "boolean") throw new HttpError(400, "active must be a boolean");
        updates.active = req.body.active ? 1 : 0;
      }
      if (Object.keys(updates).length === 0) throw new HttpError(400, "Provide at least one student field to update");
      const assignments = Object.keys(updates);
      db.prepare(`UPDATE students SET ${assignments.map((field) => `${field} = ?`).join(", ")} WHERE id = ?`)
        .run(...assignments.map((field) => updates[field]), student.id);
      const oldValues = Object.fromEntries(assignments.map((field) => [field, student[field]]));
      const newValues = Object.fromEntries(assignments.map((field) => [field, updates[field]]));
      audit(req.user.user_id, "UPDATE_STUDENT", "STUDENT", student.id, null, JSON.stringify(oldValues), JSON.stringify(newValues));
      res.json({ ok: true });
    } catch (error) {
      next(error);
    }
  });

  app.post("/api/admin/rooms", authenticate, requireRole("ADMIN"), (req, res, next) => {
    try {
      const roomCode = cleanText(req.body?.roomCode, "roomCode", 40).toUpperCase();
      const building = (req.body?.building || "").toString().trim();
      const floor = (req.body?.floor || "").toString().trim();
      const subnetCidr = cleanOptionalCidr(req.body?.subnetCidr);
      const networkProfile = cleanOptionalText(req.body?.networkProfile, "networkProfile", 100);
      const bleSecret = req.body?.bleSecret ? cleanText(req.body.bleSecret, "bleSecret", 200) : null;
      if (bleSecret && bleSecret.length < 32) {
        throw new HttpError(400, "bleSecret must contain at least 32 characters");
      }
      const id = `room_${randomUUID()}`;
      db.prepare(`
        INSERT INTO classrooms (id, room_code, building, floor, subnet_cidr, ble_secret, network_profile, active, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
      `).run(id, roomCode, building || null, floor || null, subnetCidr, bleSecret, networkProfile, new Date().toISOString());
      audit(req.user.user_id, "CREATE_ROOM", "ROOM", id);
      res.status(201).json({ id, roomCode, building, floor, subnetCidr, networkProfile, active: true });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/admin/rooms", authenticate, requireRole("ADMIN"), (_req, res) => {
    const rooms = db.prepare("SELECT * FROM classrooms ORDER BY room_code").all();
    res.json({ rooms: rooms.map((room) => ({
      id: room.id, roomCode: room.room_code, building: room.building, floor: room.floor,
      subnetCidr: room.subnet_cidr, networkProfile: room.network_profile, active: Boolean(room.active),
    })) });
  });

  app.post("/api/admin/classes", authenticate, requireRole("ADMIN"), (req, res, next) => {
    try {
      const name = cleanText(req.body?.name, "name", 100);
      const subject = cleanText(req.body?.subject, "subject", MAX_SUBJECT_LENGTH);
      const teacherId = cleanText(req.body?.teacherId, "teacherId", 100);
      const roomId = req.body?.roomId ? cleanText(req.body.roomId, "roomId", 100) : null;
      if (!db.prepare("SELECT id FROM users WHERE id = ? AND role = 'TEACHER' AND active = 1").get(teacherId)) {
        throw new HttpError(400, "teacherId must identify an active teacher");
      }
      if (roomId && !db.prepare("SELECT id FROM classrooms WHERE id = ?").get(roomId)) {
        throw new HttpError(400, "roomId is invalid");
      }
      const id = `cls_${randomUUID()}`;
      db.prepare(`
        INSERT INTO classes (id, name, subject, teacher_id, room_id, active, created_at)
        VALUES (?, ?, ?, ?, ?, 1, ?)
      `).run(id, name, subject, teacherId, roomId, new Date().toISOString());
      audit(req.user.user_id, "CREATE_CLASS", "CLASS", id);
      res.status(201).json({ id, name, subject, teacherId, roomId, active: true });
    } catch (error) {
      next(error);
    }
  });

  app.post("/api/admin/students", authenticate, requireRole("ADMIN"), (req, res, next) => {
    try {
      const rollNo = cleanText(req.body?.rollNo, "rollNo", MAX_ROLL_LENGTH).toUpperCase();
      const name = cleanText(req.body?.name, "name", MAX_NAME_LENGTH);
      const classId = req.body?.classId ? cleanText(req.body.classId, "classId", 100) : null;
      if (classId && !db.prepare("SELECT id FROM classes WHERE id = ?").get(classId)) {
        throw new HttpError(400, "classId is invalid");
      }
      if (db.prepare("SELECT id FROM students WHERE roll_no = ?").get(rollNo)) {
        throw new HttpError(409, "A student with that roll number already exists");
      }
      const id = `stu_${randomUUID()}`;
      db.prepare(`
        INSERT INTO students (id, roll_no, name, class_id, enrollment_status, active, created_at)
        VALUES (?, ?, ?, ?, 'PENDING', 1, ?)
      `).run(id, rollNo, name, classId, new Date().toISOString());
      audit(req.user.user_id, "CREATE_STUDENT", "STUDENT", id);
      res.status(201).json({ id, rollNo, name, classId, enrollmentStatus: "PENDING", active: true });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/admin/students", authenticate, requireRole("ADMIN"), (_req, res) => {
    const students = db.prepare(`
      SELECT s.id, s.roll_no, s.name, s.class_id, s.enrollment_status, s.active, s.created_at,
             c.name AS class_name,
             d.id AS device_id, d.status AS device_status, d.model, d.binding_hash,
             d.key_attestation_verified, d.approved_at, d.revoked_at
      FROM students s
      LEFT JOIN classes c ON c.id = s.class_id
      LEFT JOIN devices d ON d.student_id = s.id
      ORDER BY s.roll_no
    `).all().map((row) => ({
      id: row.id,
      rollNo: row.roll_no,
      name: row.name,
      classId: row.class_id,
      className: row.class_name,
      enrollmentStatus: row.enrollment_status,
      active: Boolean(row.active),
      createdAt: row.created_at,
      deviceId: row.device_id,
      deviceStatus: row.device_status,
      deviceModel: row.model,
      bindingHash: row.binding_hash,
      attestationVerified: Boolean(row.key_attestation_verified),
      approvedAt: row.approved_at,
      revokedAt: row.revoked_at,
    }));
    res.json({ students });
  });

  app.get("/api/admin/classes", authenticate, requireRole("ADMIN"), (_req, res) => {
    const classes = db.prepare(`
      SELECT c.id, c.name, c.subject, c.teacher_id, c.room_id, c.active, c.created_at,
             u.name AS teacher_name, r.room_code
      FROM classes c
      LEFT JOIN users u ON u.id = c.teacher_id
      LEFT JOIN classrooms r ON r.id = c.room_id
      ORDER BY c.name
    `).all().map((row) => ({
      id: row.id,
      name: row.name,
      subject: row.subject,
      teacherId: row.teacher_id,
      teacherName: row.teacher_name,
      roomId: row.room_id,
      roomCode: row.room_code,
      active: Boolean(row.active),
      createdAt: row.created_at,
    }));
    res.json({ classes });
  });

  app.get("/api/admin/devices", authenticate, requireRole("ADMIN"), (_req, res) => {
    const devices = db.prepare(`
      SELECT d.*, s.roll_no, s.name AS student_name
      FROM devices d
      JOIN students s ON s.id = d.student_id
      ORDER BY d.created_at DESC
    `).all().map((row) => ({
      id: row.id,
      studentId: row.student_id,
      rollNo: row.roll_no,
      studentName: row.student_name,
      publicKey: row.public_key,
      bindingHash: row.binding_hash,
      attestationVerified: Boolean(row.key_attestation_verified),
      model: row.model,
      status: row.status,
      approvedAt: row.approved_at,
      revokedAt: row.revoked_at,
      createdAt: row.created_at,
    }));
    res.json({ devices });
  });

  app.post("/api/admin/students/:id/enroll-qr", authenticate, requireRole("ADMIN"), (req, res, next) => {
    try {
      if (!publicServerUrl) throw new HttpError(503, "PUBLIC_SERVER_URL must be configured before issuing enrollment QR codes.");
      let serverUrl;
      try {
        const parsedUrl = new URL(publicServerUrl);
        if (!["http:", "https:"].includes(parsedUrl.protocol) || parsedUrl.username || parsedUrl.password) {
          throw new Error("Unsupported server URL");
        }
        serverUrl = parsedUrl.toString().replace(/\/+$/, "");
      } catch {
        throw new HttpError(503, "PUBLIC_SERVER_URL is not a valid absolute URL.");
      }
      const student = db.prepare("SELECT * FROM students WHERE id = ?").get(req.params.id);
      if (!student) throw new HttpError(404, "Student not found");
      db.prepare("UPDATE enroll_tokens SET consumed_at = COALESCE(consumed_at, ?) WHERE student_id = ? AND consumed_at IS NULL").run(new Date().toISOString(), student.id);
      const token = randomBytes(32).toString("hex");
      const tokenHash = createHash("sha256").update(token).digest("hex");
      const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString();
      db.prepare(`
        INSERT INTO enroll_tokens (id, student_id, token_hash, expires_at, consumed_at, issued_by, created_at)
        VALUES (?, ?, ?, ?, NULL, ?, ?)
      `).run(`tok_${randomUUID()}`, student.id, tokenHash, expiresAt, req.user.user_id, new Date().toISOString());
      audit(req.user.user_id, "ISSUE_ENROLL_QR", "STUDENT", student.id);
      const qrPayload = { student_id: student.id, enroll_token: token, server_url: serverUrl };
      res.status(201).json({
        ...qrPayload,
        qrPayload,
        rollNo: student.roll_no,
        expiresAt,
      });
    } catch (error) {
      next(error);
    }
  });

  app.post("/api/admin/devices/:id/:action", authenticate, requireRole("ADMIN"), (req, res, next) => {
    try {
      const action = req.params.action;
      if (!["approve", "revoke"].includes(action)) throw new HttpError(404, "Route not found");
      const device = db.prepare("SELECT * FROM devices WHERE id = ?").get(req.params.id);
      if (!device) throw new HttpError(404, "Device not found");
      const now = new Date().toISOString();
      if (action === "approve") {
        db.prepare("UPDATE devices SET status = 'APPROVED', approved_by = ?, approved_at = ? WHERE id = ?").run(req.user.user_id, now, device.id);
        audit(req.user.user_id, "APPROVE_DEVICE", "DEVICE", device.id);
      } else {
        db.prepare("UPDATE devices SET status = 'REVOKED', revoked_at = ? WHERE id = ?").run(now, device.id);
        audit(req.user.user_id, "REVOKE_DEVICE", "DEVICE", device.id);
      }
      res.json({ ok: true, status: action === "approve" ? "APPROVED" : "REVOKED" });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/admin/audit-logs", authenticate, requireRole("ADMIN"), (req, res) => {
    const limit = Math.min(Math.max(Number(req.query.limit) || 100, 1), 500);
    const logs = db.prepare("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?").all(limit);
    res.json({ logs });
  });

  app.get("/api/teacher/assignments", authenticate, requireRole("TEACHER"), (req, res) => {
    const assignments = db.prepare(`
      SELECT DISTINCT ta.course_id AS courseId, c.code AS courseCode, c.name AS courseName,
             ta.batch_id AS batchId, b.name AS batchName, ta.subject_id AS subjectId,
             s.code AS subjectCode, s.name AS subjectName, s.type AS subjectType
      FROM teacher_assignments ta
      JOIN courses c ON c.id = ta.course_id
      JOIN batches b ON b.id = ta.batch_id
      JOIN subjects s ON s.id = ta.subject_id
      WHERE ta.teacher_id = ? AND ta.active = 1
      ORDER BY c.code, b.name, s.code
    `).all(req.user.user_id);
    res.json({ assignments });
  });

  app.get("/api/teacher/today", authenticate, requireRole("TEACHER"), (req, res, next) => {
    try {
      const date = req.query.date ? String(req.query.date) : localDateString();
      if (!isValidIsoDate(date)) throw new HttpError(400, "date must be a valid YYYY-MM-DD value");
      const exception = getCalendarException(date);
      if (exception) return res.json({
        date,
        calendarException: { id: exception.id, name: exception.name, type: exception.type },
        lectures: [],
      });
      const dayNames = ["SUN","MON","TUE","WED","THU","FRI","SAT"];
      const day = dayNames[new Date(`${date}T00:00:00`).getDay()];
      const lectures = db.prepare(`
        SELECT ts.*, s.code AS subject_code, s.name AS subject_name, s.type AS subject_type,
               b.name AS batch_name, c.code AS course_code, c.name AS course_name,
               r.name AS room_name, ls.id AS session_id, ls.status AS session_status,
               ls.started_at AS session_started_at, ls.planned_end_at AS session_planned_end_at
        FROM timetable_slots ts
        JOIN subjects s ON s.id = ts.subject_id
        JOIN batches b ON b.id = ts.batch_id
        JOIN courses c ON c.id = ts.course_id
        JOIN rooms r ON r.id = ts.room_id
        LEFT JOIN lecture_sessions ls ON ls.timetable_slot_id = ts.id
          AND ls.status != 'CANCELLED' AND substr(ls.started_at,1,10) = ?
        WHERE ts.teacher_id = ? AND ts.active = 1
          AND ((ts.is_recurring = 1 AND ts.day_of_week = ? AND ts.date_override IS NULL
                AND NOT EXISTS (
                  SELECT 1 FROM timetable_slots replacement
                  WHERE replacement.active=1 AND replacement.is_recurring=0
                    AND replacement.batch_id=ts.batch_id AND replacement.slot_index=ts.slot_index
                    AND replacement.date_override=?
                ))
               OR (ts.is_recurring = 0 AND ts.date_override = ?))
        ORDER BY ts.start_time, ts.slot_index
      `).all(date, req.user.user_id, day, date, date);
      const now = Date.now();
      res.json({
        date,
        calendarException: null,
        lectures: lectures.map((row) => {
          const slotStart = Date.parse(`${date}T${row.start_time}:00`);
          const slotEnd = Date.parse(`${date}T${row.end_time}:00`);
          const live = row.session_id && !["FINALIZED","CANCELLED"].includes(row.session_status);
          const status = row.slot_type === "SUBSTITUTE" ? "SUBSTITUTE"
            : live || (now >= slotStart && now < slotEnd) ? "LIVE NOW"
              : row.session_status === "FINALIZED" || now >= slotEnd ? "COMPLETED" : "UPCOMING";
          return {
            id: row.id,
            courseId: row.course_id,
            courseCode: row.course_code,
            batchId: row.batch_id,
            batchName: row.batch_name,
            subjectId: row.subject_id,
            subjectCode: row.subject_code,
            subjectName: row.subject_name,
            subjectType: row.subject_type,
            roomId: row.room_id,
            roomName: row.room_name,
            startTime: row.start_time,
            endTime: row.end_time,
            slotType: row.slot_type || (row.is_recurring ? "REGULAR" : "EXTRA"),
            status,
            sessionId: row.session_id,
            sessionStatus: row.session_status,
            plannedEndAt: row.session_planned_end_at,
          };
        }),
      });
    } catch (error) {
      next(error);
    }
  });

  app.post("/api/teacher/timetable-slots/:id/start", authenticate, requireRole("TEACHER"), (req, res, next) => {
    try {
      const durationMinutes = Number(req.body?.durationMinutes ?? 10);
      if (![5,10,15].includes(durationMinutes)) throw new HttpError(400, "durationMinutes must be 5, 10, or 15");
      const slot = db.prepare(`
        SELECT ts.*, s.name AS subject_name, b.name AS batch_name
        FROM timetable_slots ts
        JOIN subjects s ON s.id=ts.subject_id
        JOIN batches b ON b.id=ts.batch_id
        WHERE ts.id=? AND ts.teacher_id=? AND ts.active=1
      `).get(req.params.id, req.user.user_id);
      if (!slot) throw new HttpError(404, "Assigned timetable slot not found");
      const today = localDateString();
      const dayNames = ["SUN","MON","TUE","WED","THU","FRI","SAT"];
      const day = dayNames[new Date(`${today}T00:00:00`).getDay()];
      if ((slot.is_recurring && slot.day_of_week !== day) ||
          (!slot.is_recurring && slot.date_override !== today)) {
        throw new HttpError(409, "Attendance can only be started from today's timetable slot");
      }
      if (getCalendarException(today)) throw new HttpError(409, "Attendance cannot start on a holiday or exam date");
      const existing = db.prepare(`
        SELECT id FROM lecture_sessions
        WHERE timetable_slot_id=? AND status NOT IN ('FINALIZED','CANCELLED')
      `).get(slot.id);
      if (existing) throw new HttpError(409, "Attendance has already been started for this slot");
      const now = new Date();
      const plannedEnd = new Date(now.getTime() + durationMinutes * 60_000);
      const id = `lec_${randomUUID()}`;
      const sessionType = slot.slot_type === "SUBSTITUTE" ? "SUBSTITUTE"
        : slot.slot_type === "EXTRA" || !slot.is_recurring ? "EXTRA" : "REGULAR";
      db.prepare(`
        INSERT INTO lecture_sessions
          (id,class_id,teacher_id,room_id,subject,started_at,planned_end_at,start_window_end,end_window_start,
           status,created_at,timetable_slot_id,subject_id,batch_id,session_type,academic_room_id)
        VALUES (?,NULL,?,NULL,?,?,?,?,?,'ACTIVE_START_WINDOW',?,?,?,?,?,?)
      `).run(id, req.user.user_id, slot.subject_name, now.toISOString(), plannedEnd.toISOString(),
        new Date(now.getTime() + 5 * 60_000).toISOString(),
        new Date(plannedEnd.getTime() - 5 * 60_000).toISOString(),
        now.toISOString(), slot.id, slot.subject_id, slot.batch_id, sessionType, slot.room_id);
      audit(req.user.user_id, "START_TIMETABLE_ATTENDANCE", "LECTURE_SESSION", id);
      res.status(201).json({
        id, timetableSlotId: slot.id, subject: slot.subject_name, batchId: slot.batch_id,
        batchName: slot.batch_name, teacherId: req.user.user_id, durationMinutes, sessionType,
        startedAt: now.toISOString(), plannedEndAt: plannedEnd.toISOString(),
        startWindowEnd: new Date(now.getTime() + 5 * 60_000).toISOString(),
        endWindowStart: new Date(plannedEnd.getTime() - 5 * 60_000).toISOString(),
        status: "ACTIVE_START_WINDOW",
      });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/teacher/disputes", authenticate, requireRole("TEACHER"), (req, res) => {
    const disputes = db.prepare(`
      SELECT d.*, s.roll_no, s.name AS student_name, ls.subject, ls.started_at,
             sub.code AS subject_code
      FROM attendance_disputes d
      JOIN lecture_sessions ls ON ls.id=d.session_id
      JOIN students s ON s.id=d.student_id
      LEFT JOIN subjects sub ON sub.id=d.subject_id
      WHERE ls.teacher_id=?
      ORDER BY CASE d.status WHEN 'PENDING' THEN 0 ELSE 1 END, d.created_at DESC
    `).all(req.user.user_id);
    res.json({ disputes });
  });

  app.post("/api/teacher/disputes", authenticate, requireRole("TEACHER"), (req, res, next) => {
    try {
      const studentId = cleanText(req.body?.studentId, "studentId", 100);
      const sessionId = cleanText(req.body?.sessionId, "sessionId", 100);
      const reason = cleanText(req.body?.reason, "reason", 500);
      const session = getOwnedLectureSession(sessionId, req.user);
      if (!isStudentEnrolledInSession(studentId, session)) throw new HttpError(404, "Student is not enrolled in this session");
      const id = `dsp_${randomUUID()}`;
      db.prepare(`
        INSERT INTO attendance_disputes (id,student_id,session_id,subject_id,reason,status,created_at)
        VALUES (?, ?, ?, ?, ?, 'PENDING', ?)
      `).run(id, studentId, sessionId, session.subject_id, reason, new Date().toISOString());
      audit(req.user.user_id, "SUBMIT_ATTENDANCE_DISPUTE", "ATTENDANCE_DISPUTE", id, reason);
      res.status(201).json({ id, studentId, sessionId, status: "PENDING" });
    } catch (error) {
      next(error);
    }
  });

  app.patch("/api/teacher/disputes/:id/respond", authenticate, requireRole("TEACHER"), (req, res, next) => {
    try {
      const action = cleanText(req.body?.action, "action", 20).toUpperCase();
      if (!["APPROVE","REJECT"].includes(action)) throw new HttpError(400, "action must be APPROVE or REJECT");
      const dispute = db.prepare("SELECT * FROM attendance_disputes WHERE id=?").get(req.params.id);
      if (!dispute) throw new HttpError(404, "Attendance dispute not found");
      const session = getOwnedLectureSession(dispute.session_id, req.user);
      if (dispute.status !== "PENDING") throw new HttpError(409, "Attendance dispute has already been resolved");
      const now = new Date().toISOString();
      db.exec("BEGIN IMMEDIATE");
      try {
        if (action === "APPROVE") {
          db.prepare(`
            INSERT INTO lecture_attendance
              (id,session_id,student_id,override_status,override_reason,overridden_by,overridden_at,
               final_status,verification_method,updated_at)
            VALUES (?, ?, ?, 'PRESENT', ?, ?, ?, 'PRESENT', 'DISPUTE', ?)
            ON CONFLICT(session_id,student_id) DO UPDATE SET
              override_status='PRESENT',override_reason=excluded.override_reason,
              overridden_by=excluded.overridden_by,overridden_at=excluded.overridden_at,
              final_status='PRESENT',verification_method='DISPUTE',updated_at=excluded.updated_at
          `).run(`lat_${randomUUID()}`, session.id, dispute.student_id, dispute.reason,
            req.user.user_id, now, now);
        }
        db.prepare("UPDATE attendance_disputes SET status=?,resolved_at=?,resolved_by=? WHERE id=?")
          .run(action === "APPROVE" ? "APPROVED" : "REJECTED", now, req.user.user_id, dispute.id);
        db.exec("COMMIT");
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
      audit(req.user.user_id, action === "APPROVE" ? "ATTENDANCE_DISPUTE_APPROVED" : "ATTENDANCE_DISPUTE_REJECTED",
        "ATTENDANCE_DISPUTE", dispute.id, dispute.reason, null, action);
      res.json({ ok: true, id: dispute.id, status: action === "APPROVE" ? "APPROVED" : "REJECTED" });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/teacher/classes", authenticate, requireRole("TEACHER"), (req, res) => {
    const classes = db.prepare(`
      SELECT c.*, r.room_code
      FROM classes c LEFT JOIN classrooms r ON r.id = c.room_id
      WHERE c.teacher_id = ? AND c.active = 1 ORDER BY c.name
    `).all(req.user.user_id);
    res.json({ classes });
  });

  app.get("/api/teacher/rooms", authenticate, requireRole("TEACHER"), (req, res) => {
    const rooms = db.prepare(`
      SELECT DISTINCT r.* FROM classrooms r
      JOIN classes c ON c.room_id = r.id
      WHERE c.teacher_id = ? AND r.active = 1 ORDER BY r.room_code
    `).all(req.user.user_id);
    res.json({ rooms: rooms.map((room) => ({ id: room.id, roomCode: room.room_code, subnetCidr: room.subnet_cidr })) });
  });

  app.get("/api/teacher/sessions", authenticate, requireRole("TEACHER"), (req, res) => {
    const sessions = db.prepare(`
      SELECT ls.*, c.name AS class_name, r.room_code, b.name AS batch_name, ar.name AS academic_room_name
      FROM lecture_sessions ls
      LEFT JOIN classes c ON c.id = ls.class_id
      LEFT JOIN classrooms r ON r.id = ls.room_id
      LEFT JOIN batches b ON b.id = ls.batch_id
      LEFT JOIN rooms ar ON ar.id = ls.academic_room_id
      WHERE ls.teacher_id = ?
      ORDER BY ls.started_at DESC
      LIMIT 100
    `).all(req.user.user_id).map((row) => ({
      id: row.id,
      classId: row.class_id,
      className: row.class_name || row.batch_name,
      roomId: row.room_id,
      roomCode: row.room_code,
      subject: row.subject,
      subjectId: row.subject_id,
      batchId: row.batch_id,
      batchName: row.batch_name,
      timetableSlotId: row.timetable_slot_id,
      sessionType: row.session_type || "REGULAR",
      academicRoomName: row.academic_room_name,
      startedAt: row.started_at,
      plannedEndAt: row.planned_end_at,
      startWindowEnd: row.start_window_end,
      endWindowStart: row.end_window_start,
      status: row.status,
    }));
    res.json({ sessions });
  });

  app.post("/api/teacher/sessions", authenticate, requireRole("TEACHER"), (req, res, next) => {
    try {
      const classId = cleanText(req.body?.classId, "classId", 100);
      const durationMinutes = Number(req.body?.durationMinutes ?? 45);
      if (![5, 10, 15, 30, 45, 60, 90, 120].includes(durationMinutes)) {
        throw new HttpError(400, "durationMinutes must be 5, 10, 15, 30, 45, 60, 90, or 120");
      }
      const classRow = db.prepare("SELECT * FROM classes WHERE id = ? AND teacher_id = ? AND active = 1").get(classId, req.user.user_id);
      if (!classRow) throw new HttpError(404, "Assigned class not found");
      const now = new Date();
      const plannedEnd = new Date(now.getTime() + durationMinutes * 60 * 1000);
      const id = `lec_${randomUUID()}`;
      db.prepare(`
        INSERT INTO lecture_sessions
          (id, class_id, teacher_id, room_id, subject, started_at, planned_end_at, start_window_end, end_window_start, status, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE_START_WINDOW', ?)
      `).run(
        id, classId, req.user.user_id, classRow.room_id, classRow.subject,
        now.toISOString(), plannedEnd.toISOString(),
        new Date(now.getTime() + 5 * 60 * 1000).toISOString(),
        new Date(plannedEnd.getTime() - 5 * 60 * 1000).toISOString(),
        now.toISOString(),
      );
      audit(req.user.user_id, "START_LECTURE", "LECTURE_SESSION", id);
      res.status(201).json({
        id, classId, teacherId: req.user.user_id, roomId: classRow.room_id, subject: classRow.subject,
        startedAt: now.toISOString(), plannedEndAt: plannedEnd.toISOString(),
        startWindowEnd: new Date(now.getTime() + 5 * 60 * 1000).toISOString(),
        endWindowStart: new Date(plannedEnd.getTime() - 5 * 60 * 1000).toISOString(),
        status: "ACTIVE_START_WINDOW",
      });
    } catch (error) {
      next(error);
    }
  });

  app.post("/api/teacher/sessions/:id/close", authenticate, requireRole("TEACHER"), (req, res, next) => {
    try {
      const session = db.prepare("SELECT * FROM lecture_sessions WHERE id = ? AND teacher_id = ?").get(req.params.id, req.user.user_id);
      if (!session) throw new HttpError(404, "Lecture session not found");
      db.prepare("UPDATE lecture_sessions SET status = 'FINALIZED' WHERE id = ?").run(session.id);
      getLectureRoster({ ...session, status: "FINALIZED" });
      audit(req.user.user_id, "FINALIZE_LECTURE", "LECTURE_SESSION", session.id, req.body?.reason || null);
      res.json({ ok: true, id: session.id, status: "FINALIZED" });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/teacher/sessions/:id", authenticate, requireRole("TEACHER"), (req, res, next) => {
    try {
      const session = db.prepare("SELECT * FROM lecture_sessions WHERE id = ? AND teacher_id = ?").get(req.params.id, req.user.user_id);
      if (!session) throw new HttpError(404, "Lecture session not found");
      res.json({
        id: session.id, classId: session.class_id, teacherId: session.teacher_id, roomId: session.room_id,
        subject: session.subject, startedAt: session.started_at, plannedEndAt: session.planned_end_at,
        startWindowEnd: session.start_window_end, endWindowStart: session.end_window_start, status: session.status,
      });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/teacher/sessions/:id/attendance", authenticate, requireRole("TEACHER"), (req, res, next) => {
    try {
      const session = db.prepare(`
        SELECT * FROM lecture_sessions WHERE id = ? AND teacher_id = ?
      `).get(req.params.id, req.user.user_id);
      if (!session) throw new HttpError(404, "Lecture session not found");
      const roster = getLectureRoster(session);
      res.json({
        sessionId: session.id,
        counts: {
          enrolled: roster.length,
          startRecorded: roster.filter((row) => row.startAt).length,
          endRecorded: roster.filter((row) => row.endAt).length,
          present: roster.filter((row) => row.status === "PRESENT").length,
          startOnly: roster.filter((row) => row.status === "START_ONLY").length,
          endOnly: roster.filter((row) => row.status === "END_ONLY").length,
          absent: roster.filter((row) => row.status === "ABSENT").length,
          technicalFailure: roster.filter((row) => row.status === "TECHNICAL_FAILURE").length,
          waiting: roster.filter((row) => row.status === "PENDING").length,
        },
        roster,
      });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/admin/courses", authenticate, requireRole("ADMIN"), (_req, res) => {
    const rows = db.prepare("SELECT * FROM courses WHERE active = 1 ORDER BY code").all();
    res.json({ courses: rows.map((row) => ({
      id: row.id, code: row.code, name: row.name, semester: row.semester,
      workingDays: JSON.parse(row.working_days),
      maxLecturesPerDay: row.max_lectures_per_day,
      slotDurationMinutes: row.slot_duration_minutes,
      dayStartTime: row.day_start_time,
      breakSlots: JSON.parse(row.break_slots),
    })) });
  });

  app.post("/api/admin/courses", authenticate, requireRole("ADMIN"), (req, res, next) => {
    try {
      const code = cleanText(req.body?.code, "code", 30).toUpperCase();
      const name = cleanText(req.body?.name, "name", 100);
      const semester = Number(req.body?.semester);
      if (!Number.isInteger(semester) || semester < 1) throw new HttpError(400, "semester must be a positive integer");
      const workingDays = Array.isArray(req.body?.workingDays) ? req.body.workingDays : ["MON","TUE","WED","THU","FRI"];
      const breakSlots = Array.isArray(req.body?.breakSlots) ? req.body.breakSlots : [];
      const now = new Date().toISOString();
      const id = `crs_${randomUUID()}`;
      db.prepare(`
        INSERT INTO courses
          (id, code, name, semester, working_days, max_lectures_per_day, slot_duration_minutes, day_start_time, break_slots, active, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
      `).run(id, code, name, semester, JSON.stringify(workingDays), Number(req.body?.maxLecturesPerDay) || 6,
        Number(req.body?.slotDurationMinutes) || 60, String(req.body?.dayStartTime || "09:00"),
        JSON.stringify(breakSlots), now);
      audit(req.user.user_id, "CREATE_COURSE", "COURSE", id);
      res.status(201).json({ id, code, name, semester });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/admin/batches", authenticate, requireRole("ADMIN"), (_req, res) => {
    const batches = db.prepare(`
      SELECT b.*, c.code AS course_code, c.name AS course_name
      FROM batches b JOIN courses c ON c.id = b.course_id
      WHERE b.active = 1 ORDER BY c.code, b.name
    `).all();
    res.json({ batches });
  });

  app.post("/api/admin/batches", authenticate, requireRole("ADMIN"), (req, res, next) => {
    try {
      const courseId = cleanText(req.body?.courseId, "courseId", 100);
      const name = cleanText(req.body?.name, "name", 50);
      const strength = Number(req.body?.strength);
      if (!Number.isInteger(strength) || strength < 1) throw new HttpError(400, "strength must be a positive integer");
      if (!db.prepare("SELECT id FROM courses WHERE id = ? AND active = 1").get(courseId)) throw new HttpError(404, "Course not found");
      const id = `bat_${randomUUID()}`;
      db.prepare("INSERT INTO batches (id, course_id, name, strength, active, created_at) VALUES (?, ?, ?, ?, 1, ?)")
        .run(id, courseId, name, strength, new Date().toISOString());
      audit(req.user.user_id, "CREATE_BATCH", "BATCH", id);
      res.status(201).json({ id, courseId, name, strength });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/admin/subjects", authenticate, requireRole("ADMIN"), (req, res) => {
    const courseId = req.query.courseId ? cleanText(String(req.query.courseId), "courseId", 100) : null;
    const subjects = courseId
      ? db.prepare("SELECT * FROM subjects WHERE course_id = ? AND active = 1 ORDER BY code").all(courseId)
      : db.prepare("SELECT * FROM subjects WHERE active = 1 ORDER BY code").all();
    res.json({ subjects });
  });

  app.post("/api/admin/subjects", authenticate, requireRole("ADMIN"), (req, res, next) => {
    try {
      const courseId = cleanText(req.body?.courseId, "courseId", 100);
      const code = cleanText(req.body?.code, "code", 30).toUpperCase();
      const name = cleanText(req.body?.name, "name", 100);
      const type = cleanText(req.body?.type, "type", 20).toUpperCase();
      const requiresRoomType = cleanText(req.body?.requiresRoomType, "requiresRoomType", 20).toUpperCase();
      const weeklyLecturesRequired = Number(req.body?.weeklyLecturesRequired);
      const consecutiveSlots = Number(req.body?.consecutiveSlots || 1);
      if (!["THEORY","LAB"].includes(type)) throw new HttpError(400, "type must be THEORY or LAB");
      if (!["CLASSROOM","LAB"].includes(requiresRoomType)) throw new HttpError(400, "requiresRoomType must be CLASSROOM or LAB");
      if (!Number.isInteger(weeklyLecturesRequired) || weeklyLecturesRequired < 1) throw new HttpError(400, "weeklyLecturesRequired must be positive");
      if (!Number.isInteger(consecutiveSlots) || consecutiveSlots < 1) throw new HttpError(400, "consecutiveSlots must be positive");
      if (!db.prepare("SELECT id FROM courses WHERE id = ? AND active = 1").get(courseId)) throw new HttpError(404, "Course not found");
      const id = `sub_${randomUUID()}`;
      db.prepare(`
        INSERT INTO subjects
          (id, course_id, code, name, type, weekly_lectures_required, consecutive_slots, requires_room_type, active, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
      `).run(id, courseId, code, name, type, weeklyLecturesRequired, consecutiveSlots, requiresRoomType, new Date().toISOString());
      audit(req.user.user_id, "CREATE_SUBJECT", "SUBJECT", id);
      res.status(201).json({ id, courseId, code, name, type, weeklyLecturesRequired, consecutiveSlots, requiresRoomType });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/admin/academic-rooms", authenticate, requireRole("ADMIN"), (_req, res) => {
    res.json({ rooms: db.prepare("SELECT * FROM rooms WHERE active = 1 ORDER BY name").all() });
  });

  app.post("/api/admin/academic-rooms", authenticate, requireRole("ADMIN"), (req, res, next) => {
    try {
      const name = cleanText(req.body?.name, "name", 100);
      const type = cleanText(req.body?.type, "type", 20).toUpperCase();
      const capacity = Number(req.body?.capacity);
      if (!["CLASSROOM","LAB"].includes(type)) throw new HttpError(400, "type must be CLASSROOM or LAB");
      if (!Number.isInteger(capacity) || capacity < 1) throw new HttpError(400, "capacity must be positive");
      const id = `room_${randomUUID()}`;
      db.prepare("INSERT INTO rooms (id, name, type, capacity, network_profile, active, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)")
        .run(id, name, type, capacity, cleanOptionalText(req.body?.networkProfile, "networkProfile", 100), new Date().toISOString());
      audit(req.user.user_id, "CREATE_ROOM", "ROOM", id);
      res.status(201).json({ id, name, type, capacity });
    } catch (error) {
      next(error);
    }
  });

  app.post("/api/admin/enrollments", authenticate, requireRole("ADMIN"), (req, res, next) => {
    try {
      const studentId = cleanText(req.body?.studentId, "studentId", 100);
      const courseId = cleanText(req.body?.courseId, "courseId", 100);
      const batchId = cleanOptionalText(req.body?.batchId, "batchId", 100);
      const subjectId = cleanOptionalText(req.body?.subjectId, "subjectId", 100);
      if (!db.prepare("SELECT id FROM students WHERE id = ? AND active = 1").get(studentId)) throw new HttpError(404, "Student not found");
      if (!db.prepare("SELECT id FROM courses WHERE id = ? AND active = 1").get(courseId)) throw new HttpError(404, "Course not found");
      const id = `enr_${randomUUID()}`;
      db.prepare("INSERT OR IGNORE INTO enrollments (id, student_id, course_id, batch_id, subject_id, created_at) VALUES (?, ?, ?, ?, ?, ?)")
        .run(id, studentId, courseId, batchId, subjectId, new Date().toISOString());
      res.status(201).json({ id, studentId, courseId, batchId, subjectId });
    } catch (error) {
      next(error);
    }
  });

  app.post("/api/admin/teacher-assignments", authenticate, requireRole("ADMIN"), (req, res, next) => {
    try {
      const teacherId = cleanText(req.body?.teacherId, "teacherId", 100);
      const courseId = cleanText(req.body?.courseId, "courseId", 100);
      const batchId = cleanText(req.body?.batchId, "batchId", 100);
      const subjectId = cleanText(req.body?.subjectId, "subjectId", 100);
      if (!db.prepare("SELECT id FROM users WHERE id = ? AND role = 'TEACHER' AND active = 1").get(teacherId)) throw new HttpError(404, "Teacher not found");
      if (!db.prepare("SELECT id FROM batches WHERE id = ? AND course_id = ?").get(batchId, courseId)) throw new HttpError(404, "Batch not found");
      if (!db.prepare("SELECT id FROM subjects WHERE id = ? AND course_id = ?").get(subjectId, courseId)) throw new HttpError(404, "Subject not found");
      const id = `tas_${randomUUID()}`;
      db.prepare("INSERT OR IGNORE INTO teacher_assignments (id, teacher_id, course_id, batch_id, subject_id, active, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)")
        .run(id, teacherId, courseId, batchId, subjectId, new Date().toISOString());
      res.status(201).json({ id, teacherId, courseId, batchId, subjectId });
    } catch (error) {
      next(error);
    }
  });

  app.post("/api/admin/timetable/generate", authenticate, requireRole("ADMIN"), (req, res, next) => {
    try {
      const courseId = cleanOptionalText(req.body?.courseId, "courseId", 100);
      const batchId = cleanOptionalText(req.body?.batchId, "batchId", 100);
      if (!courseId) throw new HttpError(400, "courseId is required");
      if (batchId) {
        res.json({ preview: generateTimetable(db, { courseId, batchId }) });
        return;
      }
      const batches = db.prepare("SELECT id FROM batches WHERE course_id = ? AND active = 1").all(courseId);
      const previews = batches.map((batch) => ({
        batchId: batch.id,
        ...generateTimetable(db, { courseId, batchId: batch.id }),
      }));
      res.json({ previews });
    } catch (error) {
      next(error);
    }
  });

  app.post("/api/admin/timetable/publish", authenticate, requireRole("ADMIN"), (req, res, next) => {
    try {
      const grid = req.body?.grid;
      if (!Array.isArray(grid) || grid.length === 0) throw new HttpError(400, "grid must contain at least one timetable slot");
      const courseIds = [...new Set(grid.map((slot) => cleanText(slot.courseId, "courseId", 100)))];
      const batchIds = [...new Set(grid.map((slot) => cleanText(slot.batchId, "batchId", 100)))];
      const snapshotId = `tms_${randomUUID()}`;
      const now = new Date().toISOString();
      db.exec("BEGIN IMMEDIATE");
      try {
        const existingSlots = db.prepare(`
          SELECT * FROM timetable_slots
          WHERE active = 1 AND is_recurring = 1 AND batch_id IN (${batchIds.map(() => "?").join(",")})
        `).all(...batchIds);
        db.prepare(`
          INSERT INTO timetable_snapshots (id,course_ids_json,batch_ids_json,slots_json,created_by,created_at)
          VALUES (?, ?, ?, ?, ?, ?)
        `).run(snapshotId, JSON.stringify(courseIds), JSON.stringify(batchIds),
          JSON.stringify(existingSlots), req.user.user_id, now);
        db.prepare(`
          UPDATE timetable_slots SET active = 0
          WHERE active = 1 AND is_recurring = 1 AND batch_id IN (${batchIds.map(() => "?").join(",")})
        `).run(...batchIds);
        for (const slot of grid) {
          const batchId = cleanText(slot.batchId, "batchId", 100);
          const courseId = cleanText(slot.courseId, "courseId", 100);
          const subjectId = cleanText(slot.subjectId, "subjectId", 100);
          const teacherId = cleanText(slot.teacherId, "teacherId", 100);
          const roomId = cleanText(slot.roomId, "roomId", 100);
          const dayOfWeek = cleanText(slot.dayOfWeek, "dayOfWeek", 10).toUpperCase();
          const slotIndex = Number(slot.slotIndex);
          if (!Number.isInteger(slotIndex) || slotIndex < 0) throw new HttpError(400, "slotIndex must be a non-negative integer");
          const id = `tts_${randomUUID()}`;
          db.prepare(`
            INSERT INTO timetable_slots
              (id,batch_id,course_id,subject_id,teacher_id,room_id,day_of_week,slot_index,start_time,end_time,is_recurring,date_override,active,created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, NULL, 1, ?)
          `).run(id, batchId, courseId, subjectId, teacherId, roomId, dayOfWeek, slotIndex,
            cleanText(slot.startTime, "startTime", 10), cleanText(slot.endTime, "endTime", 10),
            now);
        }
        db.exec("COMMIT");
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
      audit(req.user.user_id, "PUBLISH_TIMETABLE", "TIMETABLE", courseIds.join(","), null, null, snapshotId);
      res.status(201).json({ ok: true, publishedSlots: grid.length, snapshotId });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/admin/holidays", authenticate, requireRole("ADMIN"), (_req, res) => {
    const holidays = db.prepare("SELECT * FROM holidays ORDER BY start_date DESC, created_at DESC").all();
    res.json({ holidays });
  });

  app.post("/api/admin/holidays", authenticate, requireRole("ADMIN"), (req, res, next) => {
    try {
      const name = cleanText(req.body?.name, "name", 100);
      const startDate = cleanText(req.body?.startDate, "startDate", 10);
      const endDate = cleanText(req.body?.endDate, "endDate", 10);
      const type = cleanText(req.body?.type || "HOLIDAY", "type", 20).toUpperCase();
      if (!isValidIsoDate(startDate) || !isValidIsoDate(endDate) || startDate > endDate) {
        throw new HttpError(400, "startDate and endDate must be valid YYYY-MM-DD values and startDate cannot follow endDate");
      }
      if (!["HOLIDAY","EXAM"].includes(type)) throw new HttpError(400, "type must be HOLIDAY or EXAM");
      const id = `hol_${randomUUID()}`;
      const now = new Date().toISOString();
      db.prepare(`
        INSERT INTO holidays (id,name,start_date,end_date,type,created_by,created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `).run(id, name, startDate, endDate, type, req.user.user_id, now);
      audit(req.user.user_id, "CREATE_CALENDAR_EXCEPTION", "HOLIDAY", id, null, null, JSON.stringify({ startDate, endDate, type }));
      res.status(201).json({ id, name, startDate, endDate, type });
    } catch (error) {
      next(error);
    }
  });

  app.delete("/api/admin/holidays/:id", authenticate, requireRole("ADMIN"), (req, res, next) => {
    try {
      const result = db.prepare("DELETE FROM holidays WHERE id = ?").run(req.params.id);
      if (!result.changes) throw new HttpError(404, "Calendar exception not found");
      audit(req.user.user_id, "DELETE_CALENDAR_EXCEPTION", "HOLIDAY", req.params.id);
      res.json({ ok: true });
    } catch (error) {
      next(error);
    }
  });

  function getFacultyLeaveSuggestions(teacherId, date) {
    const dayNames = ["SUN","MON","TUE","WED","THU","FRI","SAT"];
    const day = dayNames[new Date(`${date}T00:00:00Z`).getUTCDay()];
    const affectedSlots = db.prepare(`
      SELECT ts.*, s.code AS subject_code, s.name AS subject_name, b.name AS batch_name
      FROM timetable_slots ts
      JOIN subjects s ON s.id = ts.subject_id
      JOIN batches b ON b.id = ts.batch_id
      WHERE ts.teacher_id = ? AND ts.active = 1
        AND ((ts.is_recurring = 1 AND ts.day_of_week = ? AND ts.date_override IS NULL)
             OR ts.date_override = ?)
      ORDER BY ts.slot_index
    `).all(teacherId, day, date);
    return affectedSlots.map((slot) => {
      const candidates = db.prepare(`
        SELECT DISTINCT u.id, u.name, u.email
        FROM teacher_assignments ta
        JOIN users u ON u.id = ta.teacher_id AND u.active = 1
        WHERE ta.course_id = ? AND ta.batch_id = ? AND ta.subject_id = ?
          AND ta.teacher_id != ? AND ta.active = 1
        ORDER BY u.name
      `).all(slot.course_id, slot.batch_id, slot.subject_id, teacherId)
        .filter((candidate) => {
          const collision = db.prepare(`
            SELECT 1 FROM timetable_slots busy
            WHERE busy.active = 1 AND busy.teacher_id = ? AND busy.slot_index = ?
              AND ((busy.is_recurring = 1 AND busy.day_of_week = ? AND busy.date_override IS NULL)
                   OR busy.date_override = ?)
            LIMIT 1
          `).get(candidate.id, slot.slot_index, day, date);
          return !collision;
        });
      return {
        slotId: slot.id,
        batchId: slot.batch_id,
        batchName: slot.batch_name,
        subjectId: slot.subject_id,
        subjectCode: slot.subject_code,
        subjectName: slot.subject_name,
        slotIndex: slot.slot_index,
        startTime: slot.start_time,
        endTime: slot.end_time,
        candidates,
      };
    });
  }

  app.get("/api/teacher/leave/preview", authenticate, requireRole("TEACHER"), (req, res, next) => {
    try {
      const date = cleanText(req.query.date, "date", 10);
      if (!isValidIsoDate(date)) throw new HttpError(400, "date must be a valid YYYY-MM-DD value");
      if (db.prepare("SELECT id FROM faculty_leaves WHERE teacher_id=? AND leave_date=?").get(req.user.user_id, date)) {
        throw new HttpError(409, "Leave for this date has already been submitted");
      }
      res.json({ date, suggestions: getFacultyLeaveSuggestions(req.user.user_id, date) });
    } catch (error) {
      next(error);
    }
  });

  app.post("/api/teacher/leave", authenticate, requireRole("TEACHER"), (req, res, next) => {
    try {
      const date = cleanText(req.body?.date, "date", 10);
      const reason = cleanOptionalText(req.body?.reason, "reason", 500);
      if (!isValidIsoDate(date)) {
        throw new HttpError(400, "date must be a valid YYYY-MM-DD value");
      }
      const id = `leave_${randomUUID()}`;
      const now = new Date().toISOString();
      if (db.prepare("SELECT id FROM faculty_leaves WHERE teacher_id = ? AND leave_date = ?").get(req.user.user_id, date)) {
        throw new HttpError(409, "Leave for this date has already been submitted");
      }
      db.prepare(`
        INSERT INTO faculty_leaves (id,teacher_id,leave_date,reason,status,created_at)
        VALUES (?, ?, ?, ?, 'OPEN', ?)
      `).run(id, req.user.user_id, date, reason, now);
      const suggestions = getFacultyLeaveSuggestions(req.user.user_id, date);
      audit(req.user.user_id, "SUBMIT_FACULTY_LEAVE", "FACULTY_LEAVE", id, reason, null,
        JSON.stringify({ affectedSlots: suggestions.length }));
      res.status(201).json({ id, date, status: "OPEN", suggestions });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/admin/faculty-leaves", authenticate, requireRole("ADMIN"), (_req, res) => {
    const leaves = db.prepare(`
      SELECT fl.*, u.name AS teacher_name, u.email AS teacher_email
      FROM faculty_leaves fl JOIN users u ON u.id = fl.teacher_id
      WHERE fl.status = 'OPEN'
      ORDER BY fl.leave_date, fl.created_at
    `).all().map((leave) => ({
      ...leave,
      suggestions: getFacultyLeaveSuggestions(leave.teacher_id, leave.leave_date),
    }));
    res.json({ leaves });
  });

  app.post("/api/admin/faculty-leaves/:id/reassign", authenticate, requireRole("ADMIN"), (req, res, next) => {
    try {
      const leave = db.prepare("SELECT * FROM faculty_leaves WHERE id = ? AND status = 'OPEN'").get(req.params.id);
      if (!leave) throw new HttpError(404, "Open faculty leave not found");
      const slotId = cleanText(req.body?.slotId, "slotId", 100);
      const substituteTeacherId = cleanText(req.body?.substituteTeacherId, "substituteTeacherId", 100);
      const original = db.prepare("SELECT * FROM timetable_slots WHERE id = ? AND teacher_id = ? AND active = 1")
        .get(slotId, leave.teacher_id);
      if (!original) throw new HttpError(404, "Affected timetable slot not found");
      const assignment = db.prepare(`
        SELECT id FROM teacher_assignments
        WHERE teacher_id = ? AND course_id = ? AND batch_id = ? AND subject_id = ? AND active = 1
      `).get(substituteTeacherId, original.course_id, original.batch_id, original.subject_id);
      if (!assignment) throw new HttpError(400, "Substitute must be assigned to the same course, batch, and subject");
      const dayNames = ["SUN","MON","TUE","WED","THU","FRI","SAT"];
      const day = dayNames[new Date(`${leave.leave_date}T00:00:00Z`).getUTCDay()];
      const collision = db.prepare(`
        SELECT id FROM timetable_slots
        WHERE active = 1 AND teacher_id = ? AND slot_index = ?
          AND ((is_recurring = 1 AND day_of_week = ? AND date_override IS NULL) OR date_override = ?)
        LIMIT 1
      `).get(substituteTeacherId, original.slot_index, day, leave.leave_date);
      if (collision) throw new HttpError(409, "Substitute teacher is already booked during this slot");
      const now = new Date().toISOString();
      const overrideId = `tts_${randomUUID()}`;
      db.exec("BEGIN IMMEDIATE");
      try {
        db.prepare(`
          INSERT INTO timetable_slots
            (id,batch_id,course_id,subject_id,teacher_id,room_id,day_of_week,slot_index,start_time,end_time,is_recurring,date_override,active,created_at,slot_type)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 1, ?, 'SUBSTITUTE')
        `).run(overrideId, original.batch_id, original.course_id, original.subject_id,
          substituteTeacherId, original.room_id, day, original.slot_index,
          original.start_time, original.end_time, leave.leave_date, now);
        const remaining = getFacultyLeaveSuggestions(leave.teacher_id, leave.leave_date)
          .filter((slot) => slot.slotId !== slotId);
        if (remaining.length === 0) {
          db.prepare("UPDATE faculty_leaves SET status='RESOLVED',resolved_at=?,resolved_by=? WHERE id=?")
            .run(now, req.user.user_id, leave.id);
        }
        db.exec("COMMIT");
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
      audit(req.user.user_id, "REASSIGN_FACULTY_LEAVE_SLOT", "TIMETABLE_SLOT", overrideId,
        null, original.teacher_id, substituteTeacherId);
      res.status(201).json({ ok: true, overrideId, substituteTeacherId });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/admin/timetable/history", authenticate, requireRole("ADMIN"), (req, res) => {
    const courseId = req.query.courseId ? String(req.query.courseId) : null;
    const rows = courseId
      ? db.prepare("SELECT * FROM timetable_snapshots WHERE instr(course_ids_json, ?) > 0 ORDER BY created_at DESC LIMIT 100").all(courseId)
      : db.prepare("SELECT * FROM timetable_snapshots ORDER BY created_at DESC LIMIT 100").all();
    res.json({ snapshots: rows.map((row) => ({
      id: row.id,
      courseIds: JSON.parse(row.course_ids_json),
      batchIds: JSON.parse(row.batch_ids_json),
      createdBy: row.created_by,
      createdAt: row.created_at,
      slotCount: JSON.parse(row.slots_json).length,
    })) });
  });

  app.post("/api/admin/timetable/history/:snapshotId/rollback", authenticate, requireRole("ADMIN"), (req, res, next) => {
    try {
      const snapshot = db.prepare("SELECT * FROM timetable_snapshots WHERE id = ?").get(req.params.snapshotId);
      if (!snapshot) throw new HttpError(404, "Timetable snapshot not found");
      const batchIds = JSON.parse(snapshot.batch_ids_json);
      const slots = JSON.parse(snapshot.slots_json);
      const currentSlots = db.prepare(`
        SELECT * FROM timetable_slots
        WHERE active = 1 AND is_recurring = 1 AND batch_id IN (${batchIds.map(() => "?").join(",")})
      `).all(...batchIds);
      const now = new Date().toISOString();
      db.exec("BEGIN IMMEDIATE");
      try {
        const newSnapshotId = `tms_${randomUUID()}`;
        db.prepare(`
          INSERT INTO timetable_snapshots (id,course_ids_json,batch_ids_json,slots_json,created_by,created_at)
          VALUES (?, ?, ?, ?, ?, ?)
        `).run(newSnapshotId, snapshot.course_ids_json, snapshot.batch_ids_json,
          JSON.stringify(currentSlots), req.user.user_id, now);
        db.prepare(`
          UPDATE timetable_slots SET active=0
          WHERE active=1 AND is_recurring=1 AND batch_id IN (${batchIds.map(() => "?").join(",")})
        `).run(...batchIds);
        for (const slot of slots) {
          db.prepare(`
            INSERT INTO timetable_slots
              (id,batch_id,course_id,subject_id,teacher_id,room_id,day_of_week,slot_index,start_time,end_time,is_recurring,date_override,active,created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, NULL, 1, ?)
          `).run(`tts_${randomUUID()}`, slot.batch_id, slot.course_id, slot.subject_id,
            slot.teacher_id, slot.room_id, slot.day_of_week, slot.slot_index,
            slot.start_time, slot.end_time, now);
        }
        db.exec("COMMIT");
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
      audit(req.user.user_id, "ROLLBACK_TIMETABLE", "TIMETABLE", req.params.snapshotId);
      res.json({ ok: true, restoredSlots: slots.length });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/timetable/batch/:batchId", authenticate, (req, res, next) => {
    try {
      const batchId = cleanText(req.params.batchId, "batchId", 100);
      const grid = db.prepare(`
        SELECT ts.*, s.code AS subject_code, s.name AS subject_name, s.type AS subject_type,
               u.name AS teacher_name, r.name AS room_name, r.type AS room_type,
               b.name AS batch_name
        FROM timetable_slots ts
        JOIN subjects s ON s.id = ts.subject_id
        JOIN users u ON u.id = ts.teacher_id
        JOIN rooms r ON r.id = ts.room_id
        JOIN batches b ON b.id = ts.batch_id
        WHERE ts.batch_id = ? AND ts.active = 1
        ORDER BY ts.day_of_week, ts.slot_index
      `).all(batchId);
      res.json({ grid });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/timetable/teacher/:teacherId", authenticate, (req, res, next) => {
    try {
      const teacherId = cleanText(req.params.teacherId, "teacherId", 100);
      const grid = db.prepare(`
        SELECT ts.*, s.code AS subject_code, s.name AS subject_name, b.name AS batch_name,
               r.name AS room_name
        FROM timetable_slots ts
        JOIN subjects s ON s.id = ts.subject_id
        JOIN batches b ON b.id = ts.batch_id
        JOIN rooms r ON r.id = ts.room_id
        WHERE ts.teacher_id = ? AND ts.active = 1
        ORDER BY ts.day_of_week, ts.slot_index
      `).all(teacherId);
      res.json({ grid });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/timetable/free-slots", authenticate, (req, res, next) => {
    try {
      const slots = findFreeSlots(db, {
        date: req.query.date ? String(req.query.date) : null,
        batchId: req.query.batchId ? String(req.query.batchId) : null,
        teacherId: req.query.teacherId ? String(req.query.teacherId) : null,
        roomType: req.query.roomType ? String(req.query.roomType).toUpperCase() : null,
      });
      res.json({ slots });
    } catch (error) {
      next(error);
    }
  });

  app.post("/api/teacher/extra-lectures", authenticate, requireRole("TEACHER"), (req, res, next) => {
    try {
      const batchId = cleanText(req.body?.batchId, "batchId", 100);
      const subjectId = cleanText(req.body?.subjectId, "subjectId", 100);
      const roomId = cleanText(req.body?.roomId, "roomId", 100);
      const date = cleanText(req.body?.date, "date", 10);
      const slotIndex = Number(req.body?.slotIndex);
      if (!Number.isInteger(slotIndex) || slotIndex < 0) throw new HttpError(400, "slotIndex must be a non-negative integer");
      const batch = db.prepare("SELECT * FROM batches WHERE id = ? AND active = 1").get(batchId);
      const subject = db.prepare("SELECT * FROM subjects WHERE id = ? AND course_id = ?").get(subjectId, batch?.course_id);
      if (!batch || !subject) throw new HttpError(404, "Batch or subject not found");
      if (!db.prepare("SELECT id FROM teacher_assignments WHERE teacher_id = ? AND batch_id = ? AND subject_id = ?").get(req.user.user_id, batchId, subjectId)) {
        throw new HttpError(403, "Teacher is not assigned to this subject and batch");
      }
      const free = findFreeSlots(db, { date, batchId, teacherId: req.user.user_id, roomType: subject.requires_room_type });
      if (!free.some((slot) => slot.slotIndex === slotIndex && slot.roomId === roomId)) {
        throw new HttpError(409, "The proposed slot has a teacher, batch, or room collision");
      }
      const course = db.prepare("SELECT * FROM courses WHERE id = ?").get(batch.course_id);
      const room = db.prepare("SELECT * FROM rooms WHERE id = ?").get(roomId);
      const times = timeFromStart(course.day_start_time, slotIndex, course.slot_duration_minutes);
      const dayNames = ["SUN","MON","TUE","WED","THU","FRI","SAT"];
      const day = dayNames[new Date(`${date}T00:00:00`).getDay()];
      const id = `tts_${randomUUID()}`;
      db.prepare(`
        INSERT INTO timetable_slots
          (id,batch_id,course_id,subject_id,teacher_id,room_id,day_of_week,slot_index,start_time,end_time,is_recurring,date_override,active,created_at,slot_type)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 1, ?, 'EXTRA')
      `).run(id, batchId, batch.course_id, subjectId, req.user.user_id, roomId, day, slotIndex,
        times.startTime, times.endTime, date, new Date().toISOString());
      res.status(201).json({ id, batchId, subjectId, roomId, date, slotIndex, roomName: room.name });
    } catch (error) {
      next(error);
    }
  });

  app.post("/api/requests", authenticate, requireRole("TEACHER"), (req, res, next) => {
    try {
      const type = cleanText(req.body?.type, "type", 20).toUpperCase();
      if (!["TAKEOVER","SWAP","EXTRA_LECTURE"].includes(type)) throw new HttpError(400, "Invalid lecture request type");
      const targetSlotId = cleanOptionalText(req.body?.targetSlotId, "targetSlotId", 100);
      let targetTeacherId = cleanOptionalText(req.body?.targetTeacherId, "targetTeacherId", 100);
      if ((type === "TAKEOVER" || type === "SWAP") && targetSlotId) {
        const targetSlot = db.prepare("SELECT * FROM timetable_slots WHERE id = ?").get(targetSlotId);
        if (!targetSlot) throw new HttpError(404, "Target slot not found");
        targetTeacherId = targetSlot.teacher_id;
      }
      const id = `req_${randomUUID()}`;
      db.prepare(`
        INSERT INTO lecture_requests
          (id,type,requester_teacher_id,target_teacher_id,target_slot_id,swap_slot_id,proposed_room_id,proposed_day,proposed_slot_index,proposed_date,subject_id,batch_id,reason,status,created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?)
      `).run(id, type, req.user.user_id, targetTeacherId,
        targetSlotId, cleanOptionalText(req.body?.swapSlotId, "swapSlotId", 100),
        cleanOptionalText(req.body?.proposedRoomId, "proposedRoomId", 100),
        cleanOptionalText(req.body?.proposedDay, "proposedDay", 10),
        req.body?.proposedSlotIndex == null ? null : Number(req.body.proposedSlotIndex),
        cleanOptionalText(req.body?.proposedDate, "proposedDate", 10),
        cleanOptionalText(req.body?.subjectId, "subjectId", 100),
        cleanOptionalText(req.body?.batchId, "batchId", 100),
        cleanOptionalText(req.body?.reason, "reason", 500),
        new Date().toISOString());
      res.status(201).json({ id, type, status: "PENDING" });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/requests", authenticate, requireRole("TEACHER","ADMIN"), (req, res) => {
    const where = req.user.role === "ADMIN"
      ? ""
      : "WHERE lr.requester_teacher_id = ? OR lr.target_teacher_id = ?";
    const params = req.user.role === "ADMIN" ? [] : [req.user.user_id, req.user.user_id];
    const requests = db.prepare(`
      SELECT lr.*, requester.name AS requester_name, target.name AS target_name
      FROM lecture_requests lr
      JOIN users requester ON requester.id = lr.requester_teacher_id
      LEFT JOIN users target ON target.id = lr.target_teacher_id
      ${where}
      ORDER BY lr.created_at DESC
    `).all(...params);
    res.json({ requests });
  });

  app.patch("/api/requests/:id/respond", authenticate, requireRole("TEACHER","ADMIN"), (req, res, next) => {
    try {
      const action = cleanText(req.body?.action, "action", 20).toUpperCase();
      if (!["APPROVE","REJECT"].includes(action)) throw new HttpError(400, "action must be APPROVE or REJECT");
      const request = db.prepare("SELECT * FROM lecture_requests WHERE id = ?").get(req.params.id);
      if (!request) throw new HttpError(404, "Lecture request not found");
      if (req.user.role === "TEACHER" && request.target_teacher_id !== req.user.user_id) {
        throw new HttpError(403, "Only the target teacher can respond");
      }
      if (request.status !== "PENDING") throw new HttpError(409, "Request has already been resolved");
      const now = new Date().toISOString();
      db.exec("BEGIN IMMEDIATE");
      try {
        if (action === "APPROVE" && request.target_slot_id) {
          const target = db.prepare("SELECT * FROM timetable_slots WHERE id = ?").get(request.target_slot_id);
          if (!target) throw new HttpError(404, "Target slot no longer exists");
          const collision = db.prepare(`
            SELECT id FROM timetable_slots
            WHERE active = 1 AND id != ? AND teacher_id = ? AND day_of_week = ? AND slot_index = ? 
              AND (date_override = ? OR (is_recurring = 1 AND date_override IS NULL))
          `).get(target.id, request.requester_teacher_id, target.day_of_week, target.slot_index,
            request.proposed_date || target.date_override);
          if (collision) throw new HttpError(409, "Approval would introduce a teacher collision");
          const overrideId = `tts_${randomUUID()}`;
          db.prepare(`
            INSERT INTO timetable_slots
              (id,batch_id,course_id,subject_id,teacher_id,room_id,day_of_week,slot_index,start_time,end_time,is_recurring,date_override,active,created_at,slot_type)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 1, ?, 'SUBSTITUTE')
          `).run(overrideId, target.batch_id, target.course_id, target.subject_id,
            request.requester_teacher_id, request.proposed_room_id || target.room_id,
            target.day_of_week, target.slot_index, target.start_time, target.end_time,
            request.proposed_date || new Date().toISOString().slice(0,10), now);
        }
        db.prepare("UPDATE lecture_requests SET status = ?, resolved_at = ?, resolved_by = ? WHERE id = ?")
          .run(action === "APPROVE" ? "APPROVED" : "REJECTED", now, req.user.user_id, request.id);
        db.exec("COMMIT");
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
      if (action === "APPROVE") {
        audit(req.user.user_id,
          req.user.role === "ADMIN" ? "FORCE_APPROVE_TAKEOVER" : "APPROVE_TAKEOVER",
          "LECTURE_REQUEST", request.id, request.reason);
      }
      res.json({ ok: true, id: request.id, status: action === "APPROVE" ? "APPROVED" : "REJECTED" });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/teacher/analytics/defaulters", authenticate, requireRole("TEACHER"), (req, res, next) => {
    try {
      const batchId = cleanText(req.query.batchId, "batchId", 100);
      const subjectId = cleanText(req.query.subjectId, "subjectId", 100);
      const assignment = db.prepare(`
        SELECT ta.course_id, b.name AS batch_name, s.code AS subject_code, s.name AS subject_name
        FROM teacher_assignments ta
        JOIN batches b ON b.id=ta.batch_id
        JOIN subjects s ON s.id=ta.subject_id
        WHERE ta.teacher_id=? AND ta.batch_id=? AND ta.subject_id=? AND ta.active=1
      `).get(req.user.user_id, batchId, subjectId);
      if (!assignment) throw new HttpError(404, "Assigned batch and subject not found");
      const rows = db.prepare(`
        SELECT st.id AS student_id, st.roll_no, st.name,
               COUNT(DISTINCT ls.id) AS total,
               COUNT(DISTINCT CASE
                 WHEN la.final_status='PRESENT' OR la.override_status='PRESENT' THEN ls.id
               END) AS attended
        FROM enrollments e
        JOIN students st ON st.id=e.student_id AND st.active=1
        LEFT JOIN lecture_sessions ls ON ls.batch_id=e.batch_id AND ls.subject_id=?
          AND ls.status='FINALIZED'
          AND NOT EXISTS (
            SELECT 1 FROM holidays h
            WHERE h.start_date <= substr(ls.started_at,1,10)
              AND h.end_date >= substr(ls.started_at,1,10)
          )
        LEFT JOIN lecture_attendance la ON la.session_id=ls.id AND la.student_id=st.id
        WHERE e.batch_id=? AND (e.subject_id IS NULL OR e.subject_id=?)
        GROUP BY st.id,st.roll_no,st.name
        ORDER BY st.roll_no
      `).all(subjectId, batchId, subjectId);
      const students = rows.map((row) => {
        const total = Number(row.total || 0);
        const attended = Number(row.attended || 0);
        const percentage = total ? Math.round(attended * 1000 / total) / 10 : 0;
        const mustAttendNext = Math.max(0, Math.ceil(3 * total - 4 * attended));
        return {
          studentId: row.student_id,
          rollNo: row.roll_no,
          name: row.name,
          attended,
          total,
          percentage,
          status: total === 0 ? "NO DATA" : percentage < 75 ? "DEFAULTER" : "OK",
          mustAttendNext,
        };
      });
      const totalConducted = students[0]?.total || 0;
      const classAverage = students.length
        ? Math.round(students.reduce((sum, student) => sum + student.percentage, 0) * 10 / students.length) / 10
        : 0;
      res.json({
        batchId,
        batchName: assignment.batch_name,
        subjectId,
        subjectCode: assignment.subject_code,
        subjectName: assignment.subject_name,
        totalConducted,
        classAverage,
        defaulterCount: students.filter((student) => student.status === "DEFAULTER").length,
        students,
      });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/student/disputes", (req, res, next) => {
    try {
      const studentId = cleanText(req.query.studentId, "studentId", 100);
      const bindingHash = cleanText(req.query.bindingHash, "bindingHash", 100);
      const device = db.prepare("SELECT * FROM devices WHERE student_id=?").get(studentId);
      if (!device || device.status !== "APPROVED" || device.binding_hash !== bindingHash) {
        throw new HttpError(403, "Device binding hash is invalid");
      }
      const disputes = db.prepare(`
        SELECT d.*, ls.subject, ls.started_at, sub.code AS subject_code
        FROM attendance_disputes d
        JOIN lecture_sessions ls ON ls.id=d.session_id
        LEFT JOIN subjects sub ON sub.id=d.subject_id
        WHERE d.student_id=? ORDER BY d.created_at DESC
      `).all(studentId);
      res.json({ disputes });
    } catch (error) {
      next(error);
    }
  });

  app.post("/api/student/disputes", (req, res, next) => {
    try {
      const studentId = cleanText(req.body?.studentId, "studentId", 100);
      const bindingHash = cleanText(req.body?.bindingHash, "bindingHash", 100);
      const sessionId = cleanText(req.body?.sessionId, "sessionId", 100);
      const reason = cleanText(req.body?.reason, "reason", 500);
      const device = db.prepare("SELECT * FROM devices WHERE student_id=?").get(studentId);
      if (!device || device.status !== "APPROVED" || device.binding_hash !== bindingHash) {
        throw new HttpError(403, "Device binding hash is invalid");
      }
      const session = db.prepare("SELECT * FROM lecture_sessions WHERE id=?").get(sessionId);
      if (!session || !isStudentEnrolledInSession(studentId, session)) {
        throw new HttpError(404, "Attendance session not found for this student");
      }
      if (db.prepare("SELECT id FROM attendance_disputes WHERE student_id=? AND session_id=? AND status='PENDING'")
        .get(studentId, sessionId)) {
        throw new HttpError(409, "A pending dispute already exists for this session");
      }
      const id = `dsp_${randomUUID()}`;
      db.prepare(`
        INSERT INTO attendance_disputes (id,student_id,session_id,subject_id,reason,status,created_at)
        VALUES (?, ?, ?, ?, ?, 'PENDING', ?)
      `).run(id, studentId, sessionId, session.subject_id, reason, new Date().toISOString());
      audit(null, "SUBMIT_ATTENDANCE_DISPUTE", "ATTENDANCE_DISPUTE", id, reason);
      res.status(201).json({ id, studentId, sessionId, status: "PENDING" });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/student/timetable", (req, res, next) => {
    try {
      const studentId = cleanText(req.query.studentId, "studentId", 100);
      const bindingHash = cleanText(req.query.bindingHash, "bindingHash", 100);
      const device = db.prepare("SELECT * FROM devices WHERE student_id = ?").get(studentId);
      if (!device || device.status !== "APPROVED" || device.binding_hash !== bindingHash) {
        throw new HttpError(403, "Device binding hash is invalid");
      }
      const batch = db.prepare(`
        SELECT b.* FROM enrollments e JOIN batches b ON b.id = e.batch_id
        WHERE e.student_id = ? AND e.batch_id IS NOT NULL
        LIMIT 1
      `).get(studentId);
      if (!batch) return res.json({ date: req.query.date || null, slots: [] });
      const date = req.query.date ? String(req.query.date) : null;
      if (date && !isValidIsoDate(date)) throw new HttpError(400, "date must be a valid YYYY-MM-DD value");
      const dayNames = ["SUN","MON","TUE","WED","THU","FRI","SAT"];
      const day = date ? dayNames[new Date(`${date}T00:00:00Z`).getUTCDay()] : null;
      const calendarException = date ? getCalendarException(date) : null;
      if (calendarException) {
        return res.json({
          batchId: batch.id,
          batchName: batch.name,
          date,
          calendarException: { name: calendarException.name, type: calendarException.type },
          slots: [],
        });
      }
      const slots = db.prepare(`
        SELECT ts.*, s.code AS subject_code, s.name AS subject_name, s.type AS subject_type,
               u.name AS teacher_name, r.name AS room_name
        FROM timetable_slots ts
        JOIN subjects s ON s.id = ts.subject_id
        JOIN users u ON u.id = ts.teacher_id
        JOIN rooms r ON r.id = ts.room_id
        WHERE ts.batch_id = ? AND ts.active = 1
          AND ((ts.is_recurring = 1 AND (? IS NULL OR ts.day_of_week = ?)
                AND (? IS NULL OR NOT EXISTS (
                  SELECT 1 FROM timetable_slots replacement
                  WHERE replacement.active=1 AND replacement.is_recurring=0
                    AND replacement.batch_id=ts.batch_id
                    AND replacement.slot_index=ts.slot_index
                    AND replacement.date_override=?
                )))
               OR (? IS NOT NULL AND ts.date_override = ?))
        ORDER BY ts.slot_index
      `).all(batch.id, day, day, date, date, date, date);
      res.json({
        batchId: batch.id,
        batchName: batch.name,
        date: date,
        slots: slots.map((row) => ({
          id: row.id,
          subjectId: row.subject_id,
          subjectCode: row.subject_code,
          subjectName: row.subject_name,
          subjectType: row.subject_type,
          teacherName: row.teacher_name,
          roomName: row.room_name,
          dayOfWeek: row.day_of_week,
          slotIndex: row.slot_index,
          startTime: row.start_time,
          endTime: row.end_time,
          sessionType: row.is_recurring ? "REGULAR" : "EXTRA",
        })),
      });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/student/subject-attendance", (req, res, next) => {
    try {
      const studentId = cleanText(req.query.studentId, "studentId", 100);
      const bindingHash = cleanText(req.query.bindingHash, "bindingHash", 100);
      const device = db.prepare("SELECT * FROM devices WHERE student_id = ?").get(studentId);
      if (!device || device.status !== "APPROVED" || device.binding_hash !== bindingHash) {
        throw new HttpError(403, "Device binding hash is invalid");
      }
      const rows = db.prepare(`
        SELECT s.id AS subject_id, s.code, s.name,
          COUNT(DISTINCT ls.id) AS total_conducted,
          COUNT(DISTINCT CASE WHEN la.final_status = 'PRESENT' OR la.override_status = 'PRESENT' THEN ls.id END) AS attended
        FROM enrollments e
        JOIN subjects s ON s.id = e.subject_id OR s.course_id = e.course_id
        LEFT JOIN lecture_sessions ls ON ls.subject_id = s.id AND ls.status = 'FINALIZED'
          AND NOT EXISTS (
            SELECT 1 FROM holidays h
            WHERE h.start_date <= substr(ls.started_at, 1, 10)
              AND h.end_date >= substr(ls.started_at, 1, 10)
          )
        LEFT JOIN lecture_attendance la ON la.session_id = ls.id AND la.student_id = e.student_id
        WHERE e.student_id = ?
        GROUP BY s.id, s.code, s.name
        ORDER BY s.code
      `).all(studentId);
      res.json({ subjects: rows.map((row) => {
        const attended = Number(row.attended || 0);
        const total = Number(row.total_conducted || 0);
        return {
          subjectId: row.subject_id,
          code: row.code,
          name: row.name,
          attended,
          total,
          percentage: total ? Math.round(attended * 1000 / total) / 10 : 0,
          below75: total > 0 && attended * 100 / total < 75,
        };
      }) });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/ping", (_req, res) => {
    res.json({ ok: true, time: new Date().toISOString() });
  });

  app.get("/api/network-profiles", (_req, res) => {
    res.json({ networkProfiles: Array.from(networkProfileCidrs.keys()) });
  });

  app.get("/api/beacon/:roomId/challenge", (req, res, next) => {
    try {
      const roomId = cleanText(req.params.roomId, "roomId", 100);
      const room = db.prepare("SELECT id FROM classrooms WHERE id = ? AND active = 1 AND ble_secret IS NOT NULL").get(roomId);
      if (!room) throw new HttpError(404, "Beacon room not found");
      res.json({ roomId, timestamp: Math.floor(Date.now() / 1000) });
    } catch (error) {
      next(error);
    }
  });

  app.post("/api/beacon/rotate", (req, res, next) => {
    try {
      const roomId = cleanText(req.body?.roomId, "roomId", 100);
      const timestamp = Number(req.body?.timestamp);
      const signature = cleanText(req.body?.signature, "signature", 100).toLowerCase();
      if (!Number.isInteger(timestamp) || Math.abs(Math.floor(Date.now() / 1000) - timestamp) > 30) {
        throw new HttpError(400, "Beacon request timestamp is invalid or expired");
      }
      const room = db.prepare("SELECT * FROM classrooms WHERE id = ? AND active = 1").get(roomId);
      if (!room?.ble_secret) throw new HttpError(404, "Configured beacon room not found");
      const expected = createHmac("sha256", room.ble_secret)
        .update(`${room.id}:${timestamp}`).digest("hex");
      const receivedBytes = Buffer.from(signature, "hex");
      const expectedBytes = Buffer.from(expected, "hex");
      if (receivedBytes.length !== expectedBytes.length || !timingSafeEqual(receivedBytes, expectedBytes)) {
        audit(null, "BEACON_AUTHENTICATION_FAILED", "ROOM", room.id);
        throw new HttpError(403, "Beacon authentication failed");
      }
      const epoch = Math.floor(Date.now() / 30_000);
      res.json({
        roomId: room.id,
        serviceUuid: beaconServiceUuid,
        epoch,
        token: rotatingBeaconTokens(room, epoch)[0],
        expiresAt: new Date((epoch + 1) * 30_000).toISOString(),
      });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/attendance/beacon-token", (req, res, next) => {
    try {
      const studentId = cleanText(req.query.studentId, "studentId", 100);
      const bindingHash = cleanText(req.query.bindingHash, "bindingHash", 100);
      const sessionId = cleanText(req.query.sessionId, "sessionId", 100);
      const device = db.prepare("SELECT * FROM devices WHERE student_id = ?").get(studentId);
      if (device?.status === "REVOKED") throw new HttpError(403, "Device has been revoked", "DEVICE_REVOKED");
      if (!device || device.status !== "APPROVED") throw new HttpError(403, "Device is not approved");
      if (device.binding_hash !== bindingHash) throw new HttpError(403, "Device binding hash does not match", "HASH_MISMATCH");
      const student = db.prepare("SELECT * FROM students WHERE id = ? AND active = 1").get(studentId);
      const session = db.prepare("SELECT * FROM lecture_sessions WHERE id = ?").get(sessionId);
      if (!student || !session || !isStudentEnrolledInSession(studentId, session)) {
        throw new HttpError(404, "Active classroom session not found");
      }
      const room = db.prepare("SELECT * FROM classrooms WHERE id = ?").get(session.room_id);
      if (!room?.ble_secret) return res.json({ enabled: false });
      const epoch = Math.floor(Date.now() / 30_000);
      res.json({
        enabled: true,
        serviceUuid: beaconServiceUuid,
        tokens: rotatingBeaconTokens(room, epoch),
        expiresAt: new Date((epoch + 1) * 30_000).toISOString(),
      });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/attendance/active-session", (req, res, next) => {
    try {
      const studentId = cleanText(req.query.studentId, "studentId", 100);
      const bindingHash = cleanText(req.query.bindingHash, "bindingHash", 100);
      const device = db.prepare("SELECT * FROM devices WHERE student_id = ?").get(studentId);
      if (device?.status === "REVOKED") throw new HttpError(403, "Device has been revoked", "DEVICE_REVOKED");
      if (!device || device.status !== "APPROVED") throw new HttpError(403, "Device is not approved");
      if (device.binding_hash !== bindingHash) throw new HttpError(403, "Device binding hash does not match", "HASH_MISMATCH");
      const student = db.prepare("SELECT * FROM students WHERE id = ? AND active = 1").get(studentId);
      if (!student) throw new HttpError(403, "Student account is unavailable");
      const session = db.prepare(`
        SELECT ls.*, COALESCE(r.room_code,ar.name) AS room_code,
               COALESCE(r.network_profile,ar.network_profile) AS network_profile
        FROM lecture_sessions ls
        LEFT JOIN classrooms r ON r.id = ls.room_id
        LEFT JOIN rooms ar ON ar.id = ls.academic_room_id
        WHERE ((ls.class_id = ? AND ? IS NOT NULL) OR EXISTS (
          SELECT 1 FROM enrollments e
          WHERE e.student_id = ? AND e.batch_id = ls.batch_id
            AND (e.subject_id IS NULL OR e.subject_id = ls.subject_id)
        ))
          AND ls.status NOT IN ('FINALIZED','CANCELLED') AND ls.planned_end_at >= ?
        ORDER BY ls.started_at DESC LIMIT 1
      `).get(student.class_id, student.class_id, studentId, new Date().toISOString());
      if (!session) return res.json({ active: false, session: null });
      res.json({
        active: true,
        session: {
          id: session.id,
          subject: session.subject,
          roomCode: session.room_code,
          networkProfile: session.network_profile || "Classroom network",
          startedAt: session.started_at,
          plannedEndAt: session.planned_end_at,
          startWindowEnd: session.start_window_end,
          endWindowStart: session.end_window_start,
          status: session.status,
        },
      });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/sessions/:id/live", authenticate, requireRole("TEACHER", "ADMIN"), (req, res, next) => {
    try {
      const session = getOwnedLectureSession(req.params.id, req.user);
      const roster = getLectureRoster(session);
      res.json({ sessionId: session.id, status: session.status, roster });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/sessions/:id/summary", authenticate, requireRole("TEACHER", "ADMIN"), (req, res, next) => {
    try {
      const session = getOwnedLectureSession(req.params.id, req.user);
      const roster = getLectureRoster(session);
      const counts = Object.fromEntries(
        ["PRESENT", "START_ONLY", "END_ONLY", "ABSENT", "EXCUSED", "LATE", "TECHNICAL_FAILURE", "PENDING"]
          .map((status) => [status, roster.filter((student) => student.status === status).length]),
      );
      res.json({ sessionId: session.id, status: session.status, counts, roster });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/sessions/:id/backup-pin", authenticate, requireRole("TEACHER", "ADMIN"), (req, res, next) => {
    try {
      const session = getOwnedLectureSession(req.params.id, req.user);
      if (["FINALIZED","CANCELLED"].includes(session.status) || Date.parse(session.planned_end_at) < Date.now()) {
        throw new HttpError(409, "Backup PIN is unavailable for a closed session");
      }
      const epoch = Math.floor(Date.now() / 30_000);
      res.set("Cache-Control", "no-store");
      res.json({
        sessionId: session.id,
        pin: rotatingBackupPin(session.id, epoch),
        expiresAt: new Date((epoch + 1) * 30_000).toISOString(),
      });
    } catch (error) {
      next(error);
    }
  });

  app.patch("/api/sessions/:id/extend", authenticate, requireRole("TEACHER", "ADMIN"), (req, res, next) => {
    try {
      const session = getOwnedLectureSession(req.params.id, req.user);
      const minutes = Number(req.body?.minutes ?? 2);
      if (!Number.isInteger(minutes) || minutes < 1 || minutes > 30) {
        throw new HttpError(400, "minutes must be a whole number between 1 and 30");
      }
      if (["FINALIZED","CANCELLED"].includes(session.status) || Date.parse(session.planned_end_at) < Date.now()) {
        throw new HttpError(409, "Only an active session can be extended");
      }
      const plannedEnd = new Date(Date.parse(session.planned_end_at) + minutes * 60_000);
      const endWindowStart = new Date(plannedEnd.getTime() - 5 * 60_000);
      db.prepare("UPDATE lecture_sessions SET planned_end_at=?,end_window_start=?,status='ACTIVE_LECTURE' WHERE id=?")
        .run(plannedEnd.toISOString(), endWindowStart.toISOString(), session.id);
      audit(req.user.user_id, "EXTEND_ATTENDANCE_SESSION", "LECTURE_SESSION", session.id, `${minutes} minutes`);
      res.json({ ok: true, sessionId: session.id, plannedEndAt: plannedEnd.toISOString(), endWindowStart: endWindowStart.toISOString() });
    } catch (error) {
      next(error);
    }
  });

  app.patch("/api/sessions/:id/review", authenticate, requireRole("TEACHER", "ADMIN"), (req, res, next) => {
    try {
      const session = getOwnedLectureSession(req.params.id, req.user);
      if (!["FINALIZED","CANCELLED"].includes(session.status) &&
          Date.parse(session.planned_end_at) > Date.now()) {
        throw new HttpError(409, "Manual review is available after the session ends");
      }
      const changes = req.body?.changes;
      if (!Array.isArray(changes) || changes.length === 0 || changes.length > 500) {
        throw new HttpError(400, "changes must contain between 1 and 500 attendance decisions");
      }
      const allowedStatuses = new Set(["PRESENT","ABSENT","EXCUSED","LATE"]);
      const normalized = changes.map((item) => {
        const studentId = cleanText(item?.studentId, "studentId", 100);
        const status = cleanText(item?.status, "status", 30).toUpperCase();
        const reason = cleanText(item?.reason, "reason", 300);
        if (!allowedStatuses.has(status)) throw new HttpError(400, "Review status must be PRESENT, ABSENT, EXCUSED, or LATE");
        if (!isStudentEnrolledInSession(studentId, session)) throw new HttpError(404, "A reviewed student is not enrolled in this session");
        return { studentId, status, reason };
      });
      if (new Set(normalized.map((item) => item.studentId)).size !== normalized.length) {
        throw new HttpError(400, "A student may appear only once in a review batch");
      }
      const now = new Date().toISOString();
      db.exec("BEGIN IMMEDIATE");
      try {
        for (const item of normalized) {
          db.prepare(`
            INSERT INTO lecture_attendance
              (id,session_id,student_id,override_status,override_reason,overridden_by,overridden_at,
               final_status,verification_method,updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'REVIEW', ?)
            ON CONFLICT(session_id,student_id) DO UPDATE SET
              override_status=excluded.override_status,override_reason=excluded.override_reason,
              overridden_by=excluded.overridden_by,overridden_at=excluded.overridden_at,
              final_status=excluded.final_status,verification_method='REVIEW',updated_at=excluded.updated_at
          `).run(`lat_${randomUUID()}`, session.id, item.studentId, item.status, item.reason,
            req.user.user_id, now, item.status, now);
          audit(req.user.user_id, "ATTENDANCE_OVERRIDE", "STUDENT", item.studentId, item.reason, null, item.status);
        }
        db.prepare("UPDATE lecture_sessions SET manual_review_state='COMPLETED' WHERE id=?").run(session.id);
        db.exec("COMMIT");
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
      res.json({ ok: true, sessionId: session.id, reviewed: normalized.length });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/sessions/:id/export", authenticate, requireRole("TEACHER", "ADMIN"), (req, res, next) => {
    try {
      const session = getOwnedLectureSession(req.params.id, req.user);
      const roster = getLectureRoster(session);
      const csvCell = (value) => {
        let text = String(value ?? "");
        if (/^[\s]*[=+\-@]/.test(text)) text = `'${text}`;
        return `"${text.replace(/"/g, '""')}"`;
      };
      const rows = [
        ["Student ID", "Roll number", "Name", "START", "END", "Status", "Override reason"],
        ...roster.map((student) => [
          student.studentId, student.rollNo, student.name, student.startAt, student.endAt,
          student.status, student.overrideReason,
        ]),
      ];
      const csv = rows.map((row) => row.map(csvCell).join(",")).join("\r\n");
      audit(req.user.user_id, "EXPORT_ATTENDANCE", "LECTURE_SESSION", session.id);
      res.type("text/csv").attachment(`attendance-${session.id}.csv`).send(csv);
    } catch (error) {
      next(error);
    }
  });

  app.post("/api/sessions/:id/override", authenticate, requireRole("TEACHER", "ADMIN"), (req, res, next) => {
    try {
      const session = getOwnedLectureSession(req.params.id, req.user);
      const studentId = cleanText(req.body?.studentId, "studentId", 100);
      const status = cleanText(req.body?.status, "status", 30).toUpperCase();
      const reason = cleanText(req.body?.reason, "reason", 500);
      if (!["PRESENT", "START_ONLY", "END_ONLY", "ABSENT", "EXCUSED", "LATE", "TECHNICAL_FAILURE"].includes(status)) {
        throw new HttpError(400, "status must be a supported attendance decision");
      }
      const student = db.prepare("SELECT * FROM students WHERE id = ? AND active = 1").get(studentId);
      if (!student || !isStudentEnrolledInSession(studentId, session)) {
        throw new HttpError(404, "Student is not enrolled in this session");
      }
      const now = new Date().toISOString();
      db.prepare(`
        INSERT INTO lecture_attendance
          (id, session_id, student_id, override_status, override_reason, overridden_by, overridden_at,
           final_status, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(session_id, student_id) DO UPDATE SET
          override_status = excluded.override_status, override_reason = excluded.override_reason,
          overridden_by = excluded.overridden_by, overridden_at = excluded.overridden_at,
          final_status = excluded.final_status, updated_at = excluded.updated_at
      `).run(
        `lat_${randomUUID()}`, session.id, student.id, status, reason,
        req.user.user_id, now, status, now,
      );
      audit(req.user.user_id, "ATTENDANCE_OVERRIDE", "STUDENT", student.id, reason, null, status);
      res.json({ ok: true, sessionId: session.id, studentId, status, reason, overriddenAt: now });
    } catch (error) {
      next(error);
    }
  });

  app.use((_req, res) => {
    res.status(404).json({ error: "Route not found" });
  });

  app.use((error, _req, res, _next) => {
    if (error instanceof HttpError) {
      return res.status(error.status).json({
        error: error.message,
        ...(error.code ? { code: error.code } : {}),
      });
    }
    if (error?.type === "entity.too.large") {
      return res.status(413).json({ error: "Request body is too large" });
    }
    if (error?.type === "entity.parse.failed") {
      return res.status(400).json({ error: "Request body must be valid JSON" });
    }
    console.error(error);
    res.status(500).json({ error: "Internal server error" });
  });

  app.database = db;
  return app;
}

module.exports = { createApp };
