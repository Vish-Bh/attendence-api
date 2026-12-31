function parseJson(value, fallback) {
  try {
    return JSON.parse(value);
  } catch {
    return fallback;
  }
}

function isValidDate(value) {
  const parsed = new Date(`${value}T00:00:00Z`);
  return /^\d{4}-\d{2}-\d{2}$/.test(value) &&
    !Number.isNaN(parsed.getTime()) &&
    parsed.toISOString().slice(0, 10) === value;
}

function timeFromStart(dayStartTime, slotIndex, slotDurationMinutes) {
  const [hours, minutes] = dayStartTime.split(":").map(Number);
  const totalStart = hours * 60 + minutes + slotIndex * slotDurationMinutes;
  const totalEnd = totalStart + slotDurationMinutes;
  const format = (total) => `${String(Math.floor(total / 60)).padStart(2, "0")}:${String(total % 60).padStart(2, "0")}`;
  return { startTime: format(totalStart), endTime: format(totalEnd) };
}

function validateInput(db, courseId, batchId) {
  const course = db.prepare("SELECT * FROM courses WHERE id = ? AND active = 1").get(courseId);
  if (!course) throw new Error(`Course not found: ${courseId}`);
  const batch = db.prepare("SELECT * FROM batches WHERE id = ? AND course_id = ? AND active = 1").get(batchId, courseId);
  if (!batch) throw new Error(`Batch not found for course: ${batchId}`);
  const subjects = db.prepare(`
    SELECT * FROM subjects WHERE course_id = ? AND active = 1
  `).all(courseId);
  if (subjects.length === 0) throw new Error(`Infeasible: course ${course.code} has no subjects`);
  return { course, batch, subjects };
}

function generateTimetable(db, { courseId, batchId }) {
  const { course, batch, subjects } = validateInput(db, courseId, batchId);
  const workingDays = parseJson(course.working_days, ["MON", "TUE", "WED", "THU", "FRI"]);
  const breakSlots = new Set(parseJson(course.break_slots, []));
  const slotCount = 10;
  const assignments = db.prepare(`
    SELECT ta.*, u.name AS teacher_name
    FROM teacher_assignments ta
    JOIN users u ON u.id = ta.teacher_id
    WHERE ta.course_id = ? AND ta.batch_id = ? AND ta.active = 1
  `).all(courseId, batchId);
  const rooms = db.prepare("SELECT * FROM rooms WHERE active = 1 ORDER BY capacity, name").all();
  const existing = db.prepare(`
    SELECT * FROM timetable_slots
    WHERE active = 1 AND is_recurring = 1
  `).all();

  const teacherAssignments = new Map();
  const subjectAssignments = new Map();
  for (const assignment of assignments) {
    const subjectId = assignment.subject_id;
    subjectAssignments.set(subjectId, [
      ...(subjectAssignments.get(subjectId) || []),
      assignment.teacher_id,
    ]);
  }

  for (const room of rooms) teacherAssignments.set(room.id, room);

  const candidates = [];
  for (const subject of subjects) {
    const teacherIds = subjectAssignments.get(subject.id) || [];
    if (teacherIds.length === 0) {
      return {
        ok: false,
        conflict: `Infeasible: ${subject.code} ${subject.name} has no assigned teacher for batch ${batch.name}`,
        grid: [],
        quality: null,
      };
    }
    for (let index = 0; index < subject.weekly_lectures_required; index += 1) {
      candidates.push({ subject, teacherIds, instance: index });
    }
  }

  candidates.sort((a, b) => {
    const teacherCountA = a.teacherIds.length;
    const teacherCountB = b.teacherIds.length;
    if (a.subject.consecutive_slots !== b.subject.consecutive_slots) {
      return b.subject.consecutive_slots - a.subject.consecutive_slots;
    }
    return teacherCountA - teacherCountB;
  });

  const grid = [];
  const occupiedTeacher = new Set();
  const occupiedRoom = new Set();
  const occupiedBatch = new Set();
  const dayCounts = new Map();
  const subjectDays = new Map();
  let nodes = 0;

  function collidesWithOtherCourse(day, slot, teacherId, roomId) {
    for (const row of existing) {
      if (row.batch_id !== batchId && row.day_of_week === day && row.slot_index === slot) {
        if (row.teacher_id === teacherId || row.room_id === roomId) return true;
      }
    }
    return false;
  }

  function place(candidateIndex) {
    if (candidateIndex >= candidates.length) return true;
    nodes += 1;
    if (nodes > 250000) return false;
    const candidate = candidates[candidateIndex];
    const subject = candidate.subject;
    const maxPerDay = course.max_lectures_per_day;
    const options = [];

    for (const day of workingDays) {
      for (let slot = 0; slot < slotCount; slot += 1) {
        if (breakSlots.has(slot) || breakSlots.has(String(slot))) continue;
        const batchKey = `${day}:${slot}`;
        if (occupiedBatch.has(batchKey)) continue;
        if ((dayCounts.get(day) || 0) >= maxPerDay) continue;

        const spans = subject.consecutive_slots > 1
          ? Array.from({ length: subject.consecutive_slots }, (_, offset) => slot + offset)
          : [slot];
        if (spans.some((spannedSlot) => spannedSlot >= slotCount || breakSlots.has(spannedSlot))) continue;
        if (spans.some((spannedSlot) => occupiedBatch.has(`${day}:${spannedSlot}`))) continue;

        for (const teacherId of candidate.teacherIds) {
          if (spans.some((spannedSlot) => occupiedTeacher.has(`${day}:${spannedSlot}:${teacherId}`))) continue;
          if (collidesWithOtherCourse(day, slot, teacherId, null)) continue;

          const eligibleRooms = rooms.filter((room) =>
            room.type === subject.requires_room_type &&
            room.capacity >= batch.strength &&
            spans.every((spannedSlot) => !occupiedRoom.has(`${day}:${spannedSlot}:${room.id}`)),
          );
          for (const room of eligibleRooms) {
            if (collidesWithOtherCourse(day, slot, teacherId, room.id)) continue;
            const subjectDayCount = (subjectDays.get(`${subject.id}:${day}`) || 0);
            options.push({
              day,
              slot,
              spans,
              teacherId,
              room,
              score: subjectDayCount * 10 + (dayCounts.get(day) || 0),
            });
          }
        }
      }
    }

    options.sort((a, b) => a.score - b.score);
    for (const option of options) {
      const keys = [];
      const teacherKeys = [];
      const roomKeys = [];
      for (const spannedSlot of option.spans) {
        keys.push(`${option.day}:${spannedSlot}`);
        teacherKeys.push(`${option.day}:${spannedSlot}:${option.teacherId}`);
        roomKeys.push(`${option.day}:${spannedSlot}:${option.room.id}`);
        occupiedBatch.add(keys[keys.length - 1]);
        occupiedTeacher.add(teacherKeys[teacherKeys.length - 1]);
        occupiedRoom.add(roomKeys[roomKeys.length - 1]);
      }
      dayCounts.set(option.day, (dayCounts.get(option.day) || 0) + option.spans.length);
      subjectDays.set(`${subject.id}:${option.day}`, (subjectDays.get(`${subject.id}:${option.day}`) || 0) + 1);

      const times = timeFromStart(course.day_start_time, option.slot, course.slot_duration_minutes);
      grid.push({
        batchId,
        courseId,
        subjectId: subject.id,
        subjectCode: subject.code,
        subjectName: subject.name,
        subjectType: subject.type,
        teacherId: option.teacherId,
        roomId: option.room.id,
        roomName: option.room.name,
        dayOfWeek: option.day,
        slotIndex: option.slot,
        startTime: times.startTime,
        endTime: timeFromStart(course.day_start_time, option.slot + option.spans.length - 1, course.slot_duration_minutes).endTime,
      });

      if (place(candidateIndex + 1)) return true;

      grid.pop();
      subjectDays.set(`${subject.id}:${option.day}`, subjectDays.get(`${subject.id}:${option.day}`) - 1);
      dayCounts.set(option.day, (dayCounts.get(option.day) || 0) - option.spans.length);
      for (const key of keys) occupiedBatch.delete(key);
      for (const key of teacherKeys) occupiedTeacher.delete(key);
      for (const key of roomKeys) occupiedRoom.delete(key);
    }
    return false;
  }

  if (!place(0)) {
    const labRoomCount = rooms.filter((room) => room.type === "LAB").length;
    return {
      ok: false,
      conflict: `Infeasible: no conflict-free timetable found for ${course.code}/${batch.name}. Check teacher assignments, room types/capacity, quotas, and ${labRoomCount} available lab room(s).`,
      grid: [],
      quality: null,
    };
  }

  const subjectCounts = new Map();
  for (const slot of grid) subjectCounts.set(slot.subjectId, (subjectCounts.get(slot.subjectId) || 0) + 1);
  const quotaMet = subjects.every((subject) =>
    subjectCounts.get(subject.id) === subject.weekly_lectures_required,
  );
  return {
    ok: true,
    conflict: null,
    grid,
    quality: {
      nodes,
      quotaMet,
      subjectsScheduled: subjectCounts.size,
      score: Math.max(0, 100 - nodes / 1000),
    },
  };
}

function findFreeSlots(db, { date, batchId, teacherId, roomType }) {
  const dayNames = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];
  const effectiveDate = date || new Date().toISOString().slice(0, 10);
  const parsedDate = new Date(`${effectiveDate}T00:00:00Z`);
  if (!isValidDate(effectiveDate)) throw new Error("date must be a valid YYYY-MM-DD value");
  if (Number.isNaN(parsedDate.getTime())) throw new Error("date must be a valid YYYY-MM-DD value");
  if (db.prepare(`
    SELECT 1 FROM holidays WHERE start_date <= ? AND end_date >= ? LIMIT 1
  `).get(effectiveDate, effectiveDate)) return [];
  const day = dayNames[parsedDate.getUTCDay()];
  const batch = batchId ? db.prepare("SELECT * FROM batches WHERE id = ? AND active = 1").get(batchId) : null;
  if (batchId && !batch) throw new Error(`Batch not found: ${batchId}`);
  const course = batch ? db.prepare("SELECT * FROM courses WHERE id = ?").get(batch.course_id) : null;
  const slotCount = course?.slot_duration_minutes ? 10 : 10;
  const breakSlots = new Set(parseJson(course?.break_slots || "[]", []));
  const rooms = db.prepare(`
    SELECT * FROM rooms WHERE active = 1
      AND (? IS NULL OR type = ?)
      AND (? IS NULL OR capacity >= (SELECT strength FROM batches WHERE id = ?))
    ORDER BY name
  `).all(roomType || null, roomType || null, batchId || null, batchId || null);
  const collisionRows = db.prepare(`
    SELECT * FROM timetable_slots
    WHERE active = 1
      AND (date_override = ? OR (is_recurring = 1 AND day_of_week = ?))
  `).all(effectiveDate, day);

  const slots = [];
  for (let slotIndex = 0; slotIndex < slotCount; slotIndex += 1) {
    if (breakSlots.has(slotIndex)) continue;
    for (const room of rooms) {
      const batchCollision = batchId && collisionRows.some((row) =>
        row.batch_id === batchId && row.slot_index === slotIndex,
      );
      const teacherCollision = teacherId && collisionRows.some((row) =>
        row.teacher_id === teacherId && row.slot_index === slotIndex,
      );
      const roomCollision = collisionRows.some((row) =>
        row.room_id === room.id && row.slot_index === slotIndex,
      );
      if (!batchCollision && !teacherCollision && !roomCollision) {
        slots.push({ slotIndex, roomId: room.id, roomName: room.name, roomType: room.type, day });
      }
    }
  }
  return slots;
}

module.exports = { generateTimetable, findFreeSlots, timeFromStart };
