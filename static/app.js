const $ = id => document.getElementById(id);
const fmt = value => value === null || value === undefined ? "—" : value;
const esc = value => String(value ?? "").replace(/[&<>"']/g, ch => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[ch]));
const time = value => { if (!value) return "—"; const d = new Date(value); return Number.isNaN(d.getTime()) ? value : d.toLocaleString(); };
function toast(message) { $("toast").textContent=message; $("toast").classList.add("show"); setTimeout(()=>$("toast").classList.remove("show"),2400); }
async function getJSON(url, options) { const response=await fetch(url,options); if(!response.ok) throw new Error("HTTP "+response.status); return response.json(); }
function renderAlerts(alerts) {
  const open=alerts.filter(a=>a.status==="open"); $("alertCount").textContent=open.length+" OPEN";
  if(!alerts.length){$("alerts").innerHTML='<div class="empty">No detections yet. Sentinel is watching for configured patterns.</div>';return;}
  $("alerts").innerHTML=alerts.slice(0,5).map(a=>'<div class="alert-item"><div class="alert-top"><span class="alert-title">'+esc(a.title)+'</span><span class="severity '+esc(a.severity)+'">'+esc(a.severity)+'</span></div><div class="alert-meta">'+esc(time(a.created_at))+' · '+a.event_count+' events · '+esc(a.remote_ip||"local activity")+'</div><div class="alert-desc">'+esc(a.description)+'</div>'+(a.status==="open"?'<button class="ack-btn" data-ack="'+a.id+'">Acknowledge</button>':'<span class="alert-meta">ACKNOWLEDGED</span>')+'</div>').join("");
}
function renderEvents(events) {
  if(!events.length){$("events").innerHTML='<tr><td colspan="5" class="empty">No matching authentication events recorded yet. Check collector status.</td></tr>';return;}
  $("events").innerHTML=events.slice(0,12).map(e=>'<tr><td class="time-cell">'+esc(time(e.timestamp))+'</td><td class="event-name">'+esc(e.message)+'</td><td>'+esc(e.username||"—")+'</td><td>'+esc(e.remote_ip||"—")+'</td><td><span class="severity '+esc(e.severity)+'">'+esc(e.severity)+'</span></td></tr>').join("");
}
async function refresh() {
  try {
    const values=await Promise.all([getJSON("/api/summary"),getJSON("/api/alerts?limit=10"),getJSON("/api/events?limit=20"),getJSON("/api/health")]);
    const summary=values[0], alerts=values[1], events=values[2], health=values[3];
    $("eventsTotal").textContent=summary.events_total; $("events24h").textContent=summary.events_24h;
    $("failures24h").textContent=summary.auth_failures_24h; $("openAlerts").textContent=summary.open_alerts;
    renderAlerts(alerts); renderEvents(events);
    const s=health.system;
    $("cpuTemp").textContent=s.cpu_temp_c==null?"Unavailable":s.cpu_temp_c+" °C";
    $("memory").textContent=s.memory_available_mb==null?"Unavailable":s.memory_available_mb.toLocaleString()+" MB";
    $("disk").textContent=s.disk_free_gb==null?"Unavailable":s.disk_free_gb+" / "+s.disk_total_gb+" GB";
    $("load").textContent=fmt(s.load_1m); $("uptime").textContent=s.uptime_hours==null?"Unavailable":s.uptime_hours+" hours";
    const c=health.collector;
    const sources=Object.entries(c.sources||{}).map(([name,value])=>name==="files"?Object.entries(value).map(([p,v])=>p.split("/").pop()+": "+v).join(" · "):name+": "+value).join(" | ");
    $("collectorStatus").textContent="Last scan: "+time(c.last_scan)+" · "+sources+(c.last_error?" · Error: "+c.last_error:"");
  } catch(error) { toast("Dashboard refresh failed. Check that Sentinel is running."); }
}
document.addEventListener("click",async event=>{
  const button=event.target.closest("[data-ack]"); if(!button)return; button.disabled=true;
  try { await getJSON("/api/alerts/"+button.dataset.ack+"/ack",{method:"POST"}); toast("Alert acknowledged."); await refresh(); }
  catch(error){toast("Could not acknowledge this alert.");button.disabled=false;}
});
$("refreshBtn").addEventListener("click",refresh);
refresh(); setInterval(refresh,10000);