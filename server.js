const express = require("express");
const cors =require("cors");

const app =  express();
app.use(cors());
app.use(express.json());

const ALLOWED_SSIDS = ["MyLaptopHotspot","ClassroomRouter"]

let sessions = [];
let attendenceRecords = [];

app.get("/api/ping", (req, res)=>{
    res.json({ok:true, time: new Date().toISOString()});
});

app.post("/api/sessions/start",(req,res)=>{
    const {subject ="General", durationMinutes =10 }=req.body;

    sessions.forEach((s)=>(s.active=false));
    const now = new Date();
    const session ={
        id: `sess_${Date.now()}`,
        subject,
        active:true,
        startedAt: now.toISOString(),
        expiresAt: new Date(now.getTime() + durationMinutes*60*1000).toISOString(),
    };

    sessions.push(session);
    res.status(201).json(session);
})

app.post("/api/sessions/:id/stop", (req,res) =>{
    const session =sessions.find((s)=> s.id ===req.params.id);
    if (!session) return res.status(404).json({error:"Session not found"});

    session.active=false;
    res.json(session);
});


app.get("/api/sessions/active", (req,res)=>{
    const now =Date.now();
    const activeSession = sessions.find(
        (s) => s.active && new Date(s.expiresAt).getTime() > now );
    if (!activeSession){
        return res.json({active:false, session:null});
    }
    res.json({active:true, session:activeSession});
    });


app.post("/api/attendance/mark",(req,res)=>{
    const{ sessionId, rollNo, name, deviceId, ssid, method='wifi'}=req.body;
    if (!sessionId || !rollNo || !deviceId    ){
        return res.status(400).json({error: "sessionId, rollNo, and deviceId are required" });
    }
    const session = sessions.find((s)=> s.id===sessionId)
    if (!session || !session.active || new Date(session.expiresAt).getTime() <= Date.now()){
        return res.status(400).json({error:"Attendance session is closed or expired"});
    }

    if (ssid && !ALLOWED_SSIDS.includes(ssid)){
        return res.status(403).json({error:`Invalid network: ${ssid}`});
    }

    const duplicate = attendenceRecords.find(
        (r)=>
            r.sessionId ==sessionId &&
        (r.rollNo ==rollNo || r.deviceId ==deviceId)
    );
    if (duplicate){
        return res.status(409).json({error:"Attendance already marked for this student or device"});

    }

    const record ={
        id: `rec_${Date.now()}`,
        sessionId,
        rollNo,
        name:name||rollNo,
        deviceId,
        ssid:ssid || "unknown",
        method,
        timestamp: new Date().toISOString(),

    };
    attendenceRecords.push(record);
    res.status(201).json({ok:true,record});

});

app.get("/api/sessions/:id/records",(req,res)=>{
    const records=attendenceRecords.filter((r)=> r.sessionId=req.params.id);
    res.json({sessionId:req.params.id, count:records.length,records});
});


const PORT =3000;
app.listen(PORT,"0.0.0.0",()=>{
    console.log(`Attendance api running at http://0.0.0.0:${PORT}`);
})