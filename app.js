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

  function attendanceStatus(attendance, session, currentTime = Date.now()) {
    if (attendance?.override_status) return attendance.override_status;
    if (attendance?.technical_failure) return "TECHNICAL_FAILURE";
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
             a.signature_verified
      FROM students s
      LEFT JOIN devices d ON d.student_id = s.id
      LEFT JOIN lecture_attendance a ON a.student_id = s.id AND a.session_id = ?
      WHERE s.class_id = ? AND s.active = 1
      ORDER BY s.roll_no
    `).all(session.id, session.class_id).map((row) => {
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
      audit(token.issued_by, "ENROLL_DEVICE", "STUDENT", studentId, null, null, bindingHash);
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
      if (!student || student.class_id !== session.class_id) throw new HttpError(403, "Student is not enrolled in this class");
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
      const bleSecret = req.body?.bleSecret ? cleanText(req.body.bleSecret, "bleSecret", 200) : null;
      if (bleSecret && bleSecret.length < 32) {
        throw new HttpError(400, "bleSecret must contain at least 32 characters");
      }
      const id = `room_${randomUUID()}`;
      db.prepare(`
        INSERT INTO classrooms (id, room_code, building, floor, subnet_cidr, ble_secret, active, created_at)
        VALUES (?, ?, ?, ?, ?, ?, 1, ?)
      `).run(id, roomCode, building || null, floor || null, subnetCidr, bleSecret, new Date().toISOString());
      audit(req.user.user_id, "CREATE_ROOM", "ROOM", id);
      res.status(201).json({ id, roomCode, building, floor, subnetCidr, active: true });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/admin/rooms", authenticate, requireRole("ADMIN"), (_req, res) => {
    const rooms = db.prepare("SELECT * FROM classrooms ORDER BY room_code").all();
    res.json({ rooms: rooms.map((room) => ({
      id: room.id, roomCode: room.room_code, building: room.building, floor: room.floor,
      subnetCidr: room.subnet_cidr, active: Boolean(room.active),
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
      SELECT ls.*, c.name AS class_name, r.room_code
      FROM lecture_sessions ls
      JOIN classes c ON c.id = ls.class_id
      LEFT JOIN classrooms r ON r.id = ls.room_id
      WHERE ls.teacher_id = ?
      ORDER BY ls.started_at DESC
      LIMIT 100
    `).all(req.user.user_id).map((row) => ({
      id: row.id,
      classId: row.class_id,
      className: row.class_name,
      roomId: row.room_id,
      roomCode: row.room_code,
      subject: row.subject,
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
      if (!Number.isInteger(durationMinutes) || durationMinutes < 15 || durationMinutes > 480) {
        throw new HttpError(400, "durationMinutes must be a whole number between 15 and 480");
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
      if (!student || !session || student.class_id !== session.class_id) {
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
        SELECT ls.*, r.room_code
        FROM lecture_sessions ls LEFT JOIN classrooms r ON r.id = ls.room_id
        WHERE ls.class_id = ? AND ls.status != 'FINALIZED' AND ls.status != 'CANCELLED'
          AND ls.planned_end_at >= ?
        ORDER BY ls.started_at DESC LIMIT 1
      `).get(student.class_id, new Date().toISOString());
      if (!session) return res.json({ active: false, session: null });
      res.json({
        active: true,
        session: {
          id: session.id,
          subject: session.subject,
          roomCode: session.room_code,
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
        ["PRESENT", "START_ONLY", "END_ONLY", "ABSENT", "TECHNICAL_FAILURE", "PENDING"]
          .map((status) => [status, roster.filter((student) => student.status === status).length]),
      );
      res.json({ sessionId: session.id, status: session.status, counts, roster });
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
      if (!["PRESENT", "START_ONLY", "END_ONLY", "ABSENT", "TECHNICAL_FAILURE"].includes(status)) {
        throw new HttpError(400, "status must be a supported attendance decision");
      }
      const student = db.prepare("SELECT * FROM students WHERE id = ? AND class_id = ? AND active = 1")
        .get(studentId, session.class_id);
      if (!student) throw new HttpError(404, "Student is not enrolled in this session's class");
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
      audit(req.user.user_id, "OVERRIDE_ATTENDANCE", "STUDENT", student.id, reason, null, status);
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
