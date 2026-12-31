# Changelog

## V2 - Smart Academic Scheduling

- Added normalized SQLite tables for courses, batches, subjects, rooms, enrollments, teacher assignments, timetable slots, and lecture requests.
- Added migration 4 for timetable-linked lecture sessions.
- Added a modular backtracking timetable generator with quotas, teacher/room/batch collisions, room capacity/type checks, breaks, and daily limits.
- Added admin course, batch, subject, room, enrollment, assignment, preview, publish, and timetable APIs.
- Added teacher extra-lecture, takeover/swap request, and approval APIs.
- Added student timetable and subject-wise attendance summary APIs.
- Added v2 setup and timetable/request sections to the existing teacher/admin dashboard.
- Added today's timetable and subject attendance cards to the Android student app.
- Preserved v1 routes and existing device binding, StrongBox/TEE attestation, nonce, network, and BLE checks.
- Added sample seed data and timetable CSP tests.

## V2.1 - Calendar, Coverage & Recovery

- Added holiday and exam date ranges; free slots are suppressed and finalized-session percentage calculations exclude sessions held inside exceptions.
- Added faculty daily leave requests with same-course/subject eligible substitute suggestions and admin reassignment to a one-day override slot.
- Added pre-publish timetable snapshots, history listing, and transactional rollback with a safety snapshot of the version being replaced.
- Added Android live-session countdown, trusted classroom-network profile badge, and one-tap START/END action during the configured checkpoint windows.
- Expanded the admin dashboard with calendar exceptions, faculty leave coverage, timetable history/rollback, and chronological audit log access.
- Added audit events for device-hash resets, forced takeover approvals, and timetable restoration.

## V2.2 - Teacher Daily Workflow

- Added teacher command-center APIs for today's calendar-aware lectures, timed timetable session starts, active-session extension, summary/roster refresh, and rotating 30-second backup PINs.
- Added rate-limited PIN check-in with `PIN` verification tracking and isolated retry limits per student; the Android student app now supports manual PIN entry while preserving its normal signed device-bound check-in.
- Added batch post-session attendance review with required override reasons and audit events, plus student dispute submission, teacher inbox, and approve/reject workflow.
- Added assigned-subject defaulter analytics with holiday-excluded totals, 75% recovery counts, and browser-generated CSV export.
- Expanded the vanilla-JavaScript teacher dashboard with today's lecture cards, active-session controls, attendance tabs/search, weekly schedule grid, request/dispute inbox, leave preview/submit, subject analytics, and extra-lecture free-slot flow.
- Added focused API tests for PIN verification, batch review audit logging, dispute approval, and defaulter calculations; schema migration 7 scopes PIN attempt throttling by student.
