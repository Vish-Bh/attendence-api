const test = require("node:test");
const assert = require("node:assert/strict");
const os = require("node:os");
const path = require("node:path");
const fs = require("node:fs");
const { DatabaseSync } = require("node:sqlite");
const { createHmac, generateKeyPairSync, sign } = require("node:crypto");
const request = require("supertest");
const { createApp } = require("./app");
const { createDatabase } = require("./db");
const { isTrustedClient, parseCidrs, parseNetworkProfileCidrs } = require("./network");

const TEST_NETWORK_PROFILES = parseNetworkProfileCidrs(
  "Room101=192.168.137.0/24;Room102=10.20.0.0/24",
);
const APP_TEST_OPTIONS = {
  jwtSecret: "test-jwt-secret-that-is-long-enough-123456789",
  bindingSecret: "test-binding-secret-that-is-long-enough-123456",
  bootstrapAdmin: { email: "admin@school.local", password: "ChangeMe123!" },
  publicServerUrl: "http://192.168.137.1:3000",
  trustedClientCidrs: ["192.168.137.0/24"],
  verifyDeviceAttestation: () => true,
};

function createTestApp(clientAddress = "192.168.137.42", networkProfileCidrs = TEST_NETWORK_PROFILES) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "attendance-api-"));
  const database = createDatabase(path.join(directory, "test.db"));
  const app = createApp({
    database,
    networkProfileCidrs,
    getClientAddress: () => clientAddress,
    ...APP_TEST_OPTIONS,
  });
  return { app, database };
}

test("server ping responds with readiness details", async () => {
  const { app, database } = createTestApp();
  const response = await request(app).get("/api/ping").expect(200);
  assert.equal(response.body.ok, true);
  assert.ok(response.body.time);
  const profiles = await request(app).get("/api/network-profiles").expect(200);
  assert.deepEqual(profiles.body.networkProfiles, ["Room101", "Room102"]);
  database.close();
});

test("allows only loopback and addresses in the configured hotspot subnet", async () => {
  const ranges = parseCidrs(["192.168.137.0/24"]);
  assert.equal(isTrustedClient("192.168.137.42", ranges), true);
  assert.equal(isTrustedClient("::ffff:192.168.137.42", ranges), true);
  assert.equal(isTrustedClient("10.0.0.42", ranges), false);
  assert.equal(isTrustedClient("::1", ranges), true);
  assert.throws(() => parseCidrs(["not-a-subnet"]), /Invalid trusted client IPv4 CIDR/);

  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "attendance-api-network-"));
  const database = createDatabase(path.join(directory, "test.db"));
  const deniedApp = createApp({
    database,
    trustedClientCidrs: ["192.168.137.0/24"],
    getClientAddress: () => "10.0.0.42",
    ...APP_TEST_OPTIONS,
  });
  const denied = await request(deniedApp).get("/api/ping").expect(403);
  assert.match(denied.body.error, /trusted local network/);
  database.close();
});

test("parses network profile CIDRs and rejects overlapping profiles", () => {
  const profiles = parseNetworkProfileCidrs(
    "RoomA=192.168.10.0/24|192.168.11.0/24;RoomB=10.10.0.0/24",
  );
  assert.equal(profiles.get("RoomA").ranges.length, 2);
  assert.throws(
    () => parseNetworkProfileCidrs("RoomA=192.168.10.0/24;RoomB=192.168.10.128/25"),
    /must not overlap/,
  );
  assert.throws(() => parseNetworkProfileCidrs("RoomA=not-a-subnet"), /Invalid trusted client IPv4 CIDR/);
});

test("adds source IP storage when opening an existing attendance database", () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "attendance-api-migration-"));
  const databasePath = path.join(directory, "legacy.db");
  const legacy = new DatabaseSync(databasePath);
  legacy.exec(`
    CREATE TABLE sessions (
      id TEXT PRIMARY KEY,
      subject TEXT NOT NULL,
      ssid_profile TEXT NOT NULL,
      active INTEGER NOT NULL DEFAULT 1,
      started_at TEXT NOT NULL,
      expires_at TEXT NOT NULL
    );
    CREATE TABLE attendance_records (
      id TEXT PRIMARY KEY,
      session_id TEXT NOT NULL,
      roll_no TEXT NOT NULL,
      name TEXT NOT NULL,
      device_id TEXT NOT NULL,
      ssid TEXT NOT NULL,
      method TEXT NOT NULL,
      timestamp TEXT NOT NULL,
      FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE,
      UNIQUE(session_id, roll_no),
      UNIQUE(session_id, device_id)
    );
  `);
  legacy.close();

  const database = createDatabase(databasePath);
  const columns = database.prepare("PRAGMA table_info(attendance_records)").all().map((column) => column.name);
  assert.ok(columns.includes("source_ip"));
  const migrationVersions = database.prepare("SELECT version FROM schema_migrations ORDER BY version").all()
    .map((migration) => migration.version);
  assert.deepEqual(migrationVersions, [1, 2, 3]);
  database.close();
});

test("refuses startup without explicit production secrets", () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "attendance-api-secrets-"));
  const database = createDatabase(path.join(directory, "test.db"));
  assert.throws(() => createApp({
    database,
    jwtSecret: "",
    bindingSecret: "",
    trustedClientCidrs: ["192.168.137.0/24"],
  }), /JWT_SECRET must be configured/);
  database.close();
});

test("legacy unauthenticated attendance and session routes are removed", async () => {
  const { app, database } = createTestApp();
  await request(app).post("/api/sessions/start").send({}).expect(404);
  await request(app).post("/api/sessions/old/stop").send({}).expect(404);
  await request(app).get("/api/sessions/active").expect(404);
  await request(app).post("/api/attendance/mark").send({}).expect(404);
  await request(app).get("/api/sessions/old/records").expect(404);
  database.close();
});

test("persists administrator accounts across app instances", async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "attendance-api-persist-"));
  const databasePath = path.join(directory, "persistent.db");
  const firstDb = createDatabase(databasePath);
  const firstApp = createApp({
    database: firstDb,
    networkProfileCidrs: TEST_NETWORK_PROFILES,
    getClientAddress: () => "192.168.137.42",
    ...APP_TEST_OPTIONS,
  });
  await request(firstApp).post("/api/auth/login")
    .send({ email: "admin@school.local", password: "ChangeMe123!" }).expect(200);
  firstDb.close();

  const secondDb = createDatabase(databasePath);
  const secondApp = createApp({
    database: secondDb,
    networkProfileCidrs: TEST_NETWORK_PROFILES,
    getClientAddress: () => "192.168.137.42",
    ...APP_TEST_OPTIONS,
  });
  const active = await request(secondApp).post("/api/auth/login")
    .send({ email: "admin@school.local", password: "ChangeMe123!" }).expect(200);
  assert.equal(active.body.user.role, "ADMIN");
  secondDb.close();
});

test("authenticates an admin and enforces role separation", async () => {
  const { app, database } = createTestApp();

  const login = await request(app)
    .post("/api/auth/login")
    .send({ email: "admin@school.local", password: "ChangeMe123!" })
    .expect(200);
  assert.equal(login.body.user.role, "ADMIN");

  const teacher = await request(app)
    .post("/api/admin/teachers")
    .set("Authorization", `Bearer ${login.body.token}`)
    .send({ staffId: "T001", email: "teacher@school.local", name: "Test Teacher", password: "Teacher123!" })
    .expect(201);
  assert.equal(teacher.body.role, "TEACHER");

  await request(app)
    .post("/api/admin/teachers")
    .send({ staffId: "T002", email: "other@school.local", name: "Other Teacher", password: "Teacher123!" })
    .expect(401);

  const teacherLogin = await request(app)
    .post("/api/auth/login")
    .send({ email: "teacher@school.local", password: "Teacher123!" })
    .expect(200);

  await request(app)
    .get("/api/admin/rooms")
    .set("Authorization", `Bearer ${teacherLogin.body.token}`)
    .expect(403);

  const room = await request(app)
    .post("/api/admin/rooms")
    .set("Authorization", `Bearer ${login.body.token}`)
    .send({ roomCode: "Room 101", subnetCidr: "192.168.137.0/24" })
    .expect(201);

  const studentClass = await request(app)
    .post("/api/admin/classes")
    .set("Authorization", `Bearer ${login.body.token}`)
    .send({ name: "TY BSc CS", subject: "IoT", teacherId: teacher.body.id, roomId: room.body.id })
    .expect(201);

  const student = await request(app)
    .post("/api/admin/students")
    .set("Authorization", `Bearer ${login.body.token}`)
    .send({ rollNo: "24CS100", name: "Student One", classId: studentClass.body.id })
    .expect(201);

  const qr = await request(app)
    .post(`/api/admin/students/${student.body.id}/enroll-qr`)
    .set("Authorization", `Bearer ${login.body.token}`)
    .expect(201);
  assert.ok(qr.body.enroll_token);
  assert.ok(qr.body.expiresAt);
  assert.deepEqual(Object.keys(qr.body.qrPayload).sort(), ["enroll_token", "server_url", "student_id"]);

  database.close();
});

test("admin can edit teachers, classrooms, classes, and students", async () => {
  const { app, database } = createTestApp();
  const login = await request(app)
    .post("/api/auth/login")
    .send({ email: "admin@school.local", password: "ChangeMe123!" })
    .expect(200);
  const headers = { Authorization: `Bearer ${login.body.token}` };
  const teacher = await request(app)
    .post("/api/admin/teachers")
    .set(headers)
    .send({ staffId: "T301", email: "teacher301@school.local", name: "Teacher Three", password: "Teacher123!" })
    .expect(201);
  const invalidRoom = await request(app)
    .post("/api/admin/rooms")
    .set(headers)
    .send({ roomCode: "Bad Room", subnetCidr: "andu" })
    .expect(400);
  assert.match(invalidRoom.body.error, /valid IPv4 CIDR/);
  const room = await request(app)
    .post("/api/admin/rooms")
    .set(headers)
    .send({ roomCode: "Room 301", subnetCidr: "192.168.137.0/24" })
    .expect(201);
  const classResult = await request(app)
    .post("/api/admin/classes")
    .set(headers)
    .send({ name: "Class 301", subject: "IoT", teacherId: teacher.body.id, roomId: room.body.id })
    .expect(201);
  const student = await request(app)
    .post("/api/admin/students")
    .set(headers)
    .send({ rollNo: "R301", name: "Learner Three", classId: classResult.body.id })
    .expect(201);

  await request(app)
    .patch(`/api/admin/teachers/${teacher.body.id}`)
    .set(headers)
    .send({ staffId: "T301A", name: "Updated Teacher", email: "updated301@school.local" })
    .expect(200);
  await request(app)
    .patch(`/api/admin/rooms/${room.body.id}`)
    .set(headers)
    .send({ subnetCidr: "not-a-cidr" })
    .expect(400);
  await request(app)
    .patch(`/api/admin/rooms/${room.body.id}`)
    .set(headers)
    .send({ roomCode: "Room 301A", building: "North", floor: "2", subnetCidr: "192.168.137.0/24", active: false })
    .expect(200);
  await request(app)
    .patch(`/api/admin/classes/${classResult.body.id}`)
    .set(headers)
    .send({ name: "Updated Class", subject: "Networks", active: false })
    .expect(200);
  await request(app)
    .patch(`/api/admin/students/${student.body.id}`)
    .set(headers)
    .send({ rollNo: "R301A", name: "Updated Learner", classId: null, active: false })
    .expect(200);

  const teachers = await request(app).get("/api/admin/teachers").set(headers).expect(200);
  assert.equal(teachers.body.teachers[0].name, "Updated Teacher");
  assert.equal(teachers.body.teachers[0].staffId, "T301A");
  const rooms = await request(app).get("/api/admin/rooms").set(headers).expect(200);
  assert.equal(rooms.body.rooms[0].roomCode, "ROOM 301A");
  assert.equal(rooms.body.rooms[0].subnetCidr, "192.168.137.0/24");
  assert.equal(rooms.body.rooms[0].active, false);
  const classes = await request(app).get("/api/admin/classes").set(headers).expect(200);
  assert.equal(classes.body.classes[0].name, "Updated Class");
  assert.equal(classes.body.classes[0].active, false);
  const students = await request(app).get("/api/admin/students").set(headers).expect(200);
  assert.equal(students.body.students[0].name, "Updated Learner");
  assert.equal(students.body.students[0].classId, null);
  assert.equal(students.body.students[0].active, false);
  database.close();
});

test("teacher can start and monitor only their assigned lecture session", async () => {
  const { app, database } = createTestApp();
  const adminLogin = await request(app)
    .post("/api/auth/login")
    .send({ email: "admin@school.local", password: "ChangeMe123!" })
    .expect(200);
  const adminHeaders = { Authorization: `Bearer ${adminLogin.body.token}` };
  const teacher = await request(app)
    .post("/api/admin/teachers")
    .set(adminHeaders)
    .send({ staffId: "T200", email: "teacher200@school.local", name: "Teacher Two", password: "Teacher123!" })
    .expect(201);
  const room = await request(app)
    .post("/api/admin/rooms")
    .set(adminHeaders)
    .send({ roomCode: "Room 201", subnetCidr: "192.168.137.0/24" })
    .expect(201);
  const classResult = await request(app)
    .post("/api/admin/classes")
    .set(adminHeaders)
    .send({ name: "Class 201", subject: "Networks", teacherId: teacher.body.id, roomId: room.body.id })
    .expect(201);
  const student = await request(app)
    .post("/api/admin/students")
    .set(adminHeaders)
    .send({ rollNo: "R201", name: "Learner One", classId: classResult.body.id })
    .expect(201);
  const teacherLogin = await request(app)
    .post("/api/auth/login")
    .send({ email: "teacher200@school.local", password: "Teacher123!" })
    .expect(200);
  const teacherHeaders = { Authorization: `Bearer ${teacherLogin.body.token}` };
  const classes = await request(app).get("/api/teacher/classes").set(teacherHeaders).expect(200);
  assert.equal(classes.body.classes.length, 1);
  await request(app)
    .post("/api/teacher/sessions")
    .set(teacherHeaders)
    .send({ classId: classResult.body.id, durationMinutes: 14 })
    .expect(400);
  const started = await request(app)
    .post("/api/teacher/sessions")
    .set(teacherHeaders)
    .send({ classId: classResult.body.id, durationMinutes: 45 })
    .expect(201);
  assert.equal(started.body.status, "ACTIVE_START_WINDOW");
  const sessions = await request(app).get("/api/teacher/sessions").set(teacherHeaders).expect(200);
  assert.equal(sessions.body.sessions[0].id, started.body.id);
  const attendance = await request(app)
    .get(`/api/teacher/sessions/${started.body.id}/attendance`)
    .set(teacherHeaders)
    .expect(200);
  assert.equal(attendance.body.counts.enrolled, 1);
  assert.equal(attendance.body.roster[0].studentId, student.body.id);
  assert.equal(attendance.body.roster[0].status, "PENDING");
  await request(app)
    .get(`/api/sessions/${started.body.id}/live`)
    .set(teacherHeaders)
    .expect(200);
  await request(app)
    .post(`/api/sessions/${started.body.id}/override`)
    .set(teacherHeaders)
    .send({ studentId: student.body.id, status: "PRESENT" })
    .expect(400);
  await request(app)
    .post(`/api/sessions/${started.body.id}/override`)
    .set(teacherHeaders)
    .send({ studentId: student.body.id, status: "PRESENT", reason: "Teacher verified the student in class." })
    .expect(200);
  const summary = await request(app)
    .get(`/api/sessions/${started.body.id}/summary`)
    .set(teacherHeaders)
    .expect(200);
  assert.equal(summary.body.counts.PRESENT, 1);
  assert.match(summary.body.roster[0].overrideReason, /verified/);
  const pastTimestamp = new Date(Date.now() - 60 * 60 * 1000).toISOString();
  const additionalStudents = [
    { id: "student-start-only", roll: "R202", name: "Start Only" },
    { id: "student-end-only", roll: "R203", name: "End Only" },
    { id: "student-absent", roll: "R204", name: "Absent" },
    { id: "student-technical", roll: "R205", name: "Technical Failure" },
  ];
  for (const item of additionalStudents) {
    database.prepare(`
      INSERT INTO students (id, roll_no, name, class_id, enrollment_status, active, created_at)
      VALUES (?, ?, ?, ?, 'APPROVED', 1, ?)
    `).run(item.id, item.roll, item.name, classResult.body.id, pastTimestamp);
  }
  database.prepare(`
    INSERT INTO lecture_attendance (id, session_id, student_id, start_at, final_status, updated_at)
    VALUES ('start-only-row', ?, 'student-start-only', ?, 'PENDING', ?)
  `).run(started.body.id, pastTimestamp, pastTimestamp);
  database.prepare(`
    INSERT INTO lecture_attendance (id, session_id, student_id, end_at, final_status, updated_at)
    VALUES ('end-only-row', ?, 'student-end-only', ?, 'PENDING', ?)
  `).run(started.body.id, pastTimestamp, pastTimestamp);
  database.prepare(`
    INSERT INTO lecture_attendance (id, session_id, student_id, technical_failure, final_status, updated_at)
    VALUES ('technical-row', ?, 'student-technical', 1, 'TECHNICAL_FAILURE', ?)
  `).run(started.body.id, pastTimestamp);
  database.prepare("UPDATE lecture_sessions SET status = 'FINALIZED' WHERE id = ?").run(started.body.id);
  const finalSummary = await request(app)
    .get(`/api/sessions/${started.body.id}/summary`)
    .set("Authorization", `Bearer ${teacherLogin.body.token}`)
    .expect(200);
  assert.deepEqual(
    ["PRESENT", "START_ONLY", "END_ONLY", "ABSENT", "TECHNICAL_FAILURE"]
      .map((status) => finalSummary.body.counts[status]),
    [1, 1, 1, 1, 1],
  );
  const exported = await request(app)
    .get(`/api/sessions/${started.body.id}/export`)
    .set(teacherHeaders)
    .expect(200);
  assert.match(exported.text, /"Student ID","Roll number","Name"/);
  await request(app)
    .get(`/api/teacher/sessions/${started.body.id}/attendance`)
    .expect(401);
  database.close();
});

test("enforces START and END windows and accepts signed dual checkpoints", async () => {
  const { app, database } = createTestApp();
  const adminId = database.prepare("SELECT id FROM users WHERE role = 'ADMIN'").get().id;
  const now = new Date();
  const sessionId = "lecture-checkpoints";
  const classId = "class-checkpoints";
  const studentId = "student-checkpoints";
  const roomId = "room-checkpoints";
  const roomSecret = "local-beacon-secret-longer-than-thirty-two-characters";
  const keyPair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const publicKey = keyPair.publicKey.export({ type: "spki", format: "pem" });
  const bindingHash = createHmac("sha256", APP_TEST_OPTIONS.bindingSecret)
    .update(`${studentId}:${publicKey}`).digest("hex");
  database.prepare(`
    INSERT INTO classrooms (id, room_code, subnet_cidr, ble_secret, active, created_at)
    VALUES (?, 'Checkpoint Room', '192.168.137.0/24', ?, 1, ?)
  `).run(roomId, roomSecret, now.toISOString());
  database.prepare(`
    INSERT INTO classes (id, name, subject, teacher_id, room_id, active, created_at)
    VALUES (?, 'Checkpoint Class', 'Networks', ?, ?, 1, ?)
  `).run(classId, adminId, roomId, now.toISOString());
  database.prepare(`
    INSERT INTO students (id, roll_no, name, class_id, enrollment_status, active, created_at)
    VALUES (?, 'C001', 'Checkpoint Student', ?, 'APPROVED', 1, ?)
  `).run(studentId, classId, now.toISOString());
  database.prepare(`
    INSERT INTO devices (id, student_id, public_key, binding_hash, status, created_at)
    VALUES ('device-checkpoints', ?, ?, ?, 'APPROVED', ?)
  `).run(studentId, publicKey, bindingHash, now.toISOString());
  const plannedEnd = new Date(now.getTime() + 45 * 60 * 1000);
  database.prepare(`
    INSERT INTO lecture_sessions
      (id, class_id, teacher_id, room_id, subject, started_at, planned_end_at,
       start_window_end, end_window_start, status, created_at)
    VALUES (?, ?, ?, ?, 'Networks', ?, ?, ?, ?, 'ACTIVE_START_WINDOW', ?)
  `).run(
    sessionId, classId, adminId, roomId,
    now.toISOString(), plannedEnd.toISOString(),
    new Date(now.getTime() + 5 * 60 * 1000).toISOString(),
    new Date(plannedEnd.getTime() - 5 * 60 * 1000).toISOString(),
    now.toISOString(),
  );

  async function signedRequest(checkpoint, includeBeacon = true) {
    const nonceResponse = await request(app)
      .get(`/api/attendance/nonce?studentId=${studentId}&bindingHash=${bindingHash}`)
      .expect(200);
    const beacon = await request(app)
      .get(`/api/attendance/beacon-token?sessionId=${sessionId}&studentId=${studentId}&bindingHash=${bindingHash}`)
      .expect(200);
    assert.equal(beacon.body.enabled, true);
    assert.equal(beacon.body.tokens[0].length, 24);
    const beaconToken = beacon.body.tokens[0];
    const payload = includeBeacon
      ? `${nonceResponse.body.nonce}:${sessionId}:${checkpoint}:${beaconToken}`
      : `${nonceResponse.body.nonce}:${sessionId}:${checkpoint}`;
    return {
      sessionId,
      studentId,
      bindingHash,
      nonce: nonceResponse.body.nonce,
      ...(includeBeacon ? { beaconToken } : {}),
      signature: sign("sha256", Buffer.from(payload), keyPair.privateKey).toString("base64"),
    };
  }

  const challenge = await request(app).get(`/api/beacon/${roomId}/challenge`).expect(200);
  const rotationSignature = createHmac("sha256", roomSecret)
    .update(`${roomId}:${challenge.body.timestamp}`).digest("hex");
  const rotated = await request(app).post("/api/beacon/rotate")
    .send({ roomId, timestamp: challenge.body.timestamp, signature: rotationSignature })
    .expect(200);
  assert.equal(rotated.body.token.length, 24);

  const start = await signedRequest("START");
  await request(app).post("/api/attendance/start").send(start).expect(201);
  const end = await signedRequest("END");
  const outsideWindow = await request(app).post("/api/attendance/end").send(end).expect(403);
  assert.equal(outsideWindow.body.code, "CHECKPOINT_WINDOW_CLOSED");
  const adjustedNow = new Date();
  database.prepare("UPDATE lecture_sessions SET end_window_start = ?, planned_end_at = ? WHERE id = ?")
    .run(new Date(adjustedNow.getTime() - 30_000).toISOString(),
      new Date(adjustedNow.getTime() + 60_000).toISOString(), sessionId);
  const invalidBeacon = await request(app).post("/api/attendance/end")
    .send({ ...end, beaconToken: "00".repeat(12) }).expect(403);
  assert.equal(invalidBeacon.body.code, "BEACON_VERIFICATION_FAILED");
  const noBeacon = await signedRequest("END", false);
  const noBeaconResponse = await request(app).post("/api/attendance/end").send(noBeacon).expect(201);
  assert.equal(noBeaconResponse.body.checkpoint, "END");

  database.prepare("UPDATE lecture_sessions SET status = 'FINALIZED' WHERE id = ?").run(sessionId);
  const adminLogin = await request(app).post("/api/auth/login")
    .send({ email: "admin@school.local", password: "ChangeMe123!" }).expect(200);
  const summary = await request(app).get(`/api/sessions/${sessionId}/summary`)
    .set("Authorization", `Bearer ${adminLogin.body.token}`).expect(200);
  assert.equal(summary.body.counts.PRESENT, 1);
  database.close();
});
