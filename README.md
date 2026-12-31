# Attendance API

## Required configuration

Copy `.env.example` to a private `.env` file and configure all secrets before starting the API. `JWT_SECRET` and `BINDING_SECRET` must each be at least 32 characters. The bootstrap admin credentials are used only when the database has no administrator; choose a unique password and change it after the first login. Do not commit `.env` or private attestation roots.

`PUBLIC_SERVER_URL` is the reachable API origin embedded in one-time enrollment QR codes. `ANDROID_ATTESTATION_ROOTS_FILE` must point to a PEM bundle of trusted Android hardware-attestation root certificates; enrollment fails closed when roots are missing, the chain is untrusted, the attested public key does not match, or the attestation challenge is wrong. The Android app prefers StrongBox and falls back only to a key that it confirms is hardware-backed in the device TEE; software-backed keys are rejected.

Set `TRUSTED_CLIENT_CIDRS` to the LAN ranges allowed to reach the API. Configure each classroom CIDR in the admin portal. If a classroom has an ESP32 beacon, configure a random per-room secret of at least 32 characters in the admin portal and provision the same value to the ESP32 using local build flags. Never put room secrets in source control.

The beacon sketch in `beacon/esp32_attendance_beacon.ino` requires the Arduino ESP32 BLE, ArduinoJson, and mbedTLS libraries. Configure `WIFI_SSID`, `WIFI_PASSWORD`, `API_BASE_URL`, `CLASSROOM_ID`, and `BEACON_SECRET` as local build definitions. The ESP32 obtains a short-lived server challenge, authenticates to `/api/beacon/rotate`, and advertises the 96-bit rotating token as service data.

## API behavior

- Students submit signed `POST /api/attendance/start` and `POST /api/attendance/end` checkpoints. The server validates classroom network, one-time nonce, signature, device binding, checkpoint window, and (when enabled for the room) the rotating BLE token.
- Checkpoint windows are the first and last five minutes of a teacher-created session. Session duration must be 15 minutes or longer.
- Teacher-scoped `GET /api/sessions/:id/live`, `/summary`, and `/export` routes and `POST /api/sessions/:id/override` require a teacher/admin bearer token. Every override requires a non-empty reason and is audited.
- Legacy unauthenticated session and attendance routes have been removed.

## Database status

The current runtime database remains SQLite (`DB_PATH`) with versioned, transactional SQLite schema migrations. PostgreSQL runtime support and a PostgreSQL deployment profile are not yet implemented; do not treat this service as a PostgreSQL production deployment.

## V2 smart scheduling

Schema migration 4 adds courses, batches, subjects, rooms, student enrollments, teacher assignments, timetable slots, lecture requests, and v2 fields on lecture sessions. Existing v1 users, devices, classrooms, sessions, attendance records, and API routes remain compatible.

Key v2 endpoints:

- `POST /api/admin/courses`, `/api/admin/batches`, `/api/admin/subjects`, `/api/admin/rooms`
- `POST /api/admin/enrollments`, `/api/admin/teacher-assignments`
- `POST /api/admin/timetable/generate`, `/api/admin/timetable/publish`
- `GET /api/timetable/batch/:batchId`, `/api/timetable/teacher/:teacherId`, `/api/timetable/free-slots`
- `POST /api/teacher/extra-lectures`, `POST /api/requests`, `PATCH /api/requests/:id/respond`
- `GET /api/student/timetable`, `/api/student/subject-attendance`

Seed the sample BSc CS data with:

```powershell
$env:DB_PATH="C:\your\path\attendance.db"
npm run seed
```

Run verification with:

```powershell
npm test
npm start
```

Schema migration 5 adds holiday/exam exceptions, faculty leave requests, timetable version snapshots, and classroom network-profile labels. Configure date ranges in the admin **Holiday / Exam Calendar** tab; holidays and exam ranges suppress free-slot results and are excluded from attendance percentage calculations. Teachers can submit daily leave from `POST /api/teacher/leave`; administrators review eligible free substitutes in `GET /api/admin/faculty-leaves` and reassign with `POST /api/admin/faculty-leaves/:id/reassign`. Timetable publish automatically saves the previous published rows; view snapshots at `GET /api/admin/timetable/history` and restore with `POST /api/admin/timetable/history/:snapshotId/rollback`.
