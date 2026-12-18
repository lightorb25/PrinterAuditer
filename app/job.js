// 점검 상세 화면: 진행 중인 작업의 로그와 진행률을 2초마다 이어 받는다. 외부 라이브러리 없음.
(function () {
  var view = document.getElementById('job-log');
  if (!view || view.dataset.active !== '1') return;
  var jobId = view.dataset.jobId;
  var after = Number(view.dataset.after || 0);
  var failures = 0;
  var statusEl = document.querySelector('[data-job-status]');
  var progressEl = document.querySelector('[data-job-progress]');
  var barEl = document.querySelector('[data-job-bar]');

  function nearBottom() { return view.scrollHeight - view.scrollTop - view.clientHeight < 40; }
  function line(entry) {
    var row = document.createElement('div');
    row.className = 'log-line ' + entry.level;
    var time = document.createElement('time');
    time.textContent = entry.ts;
    var text = document.createElement('span');
    text.textContent = entry.message;
    row.appendChild(time); row.appendChild(text);
    return row;
  }
  function notice(message) {
    view.appendChild(line({ ts: '', level: 'error', message: message }));
    view.scrollTop = view.scrollHeight;
  }
  function poll() {
    fetch('/jobs/' + jobId + '/log?after=' + after, { credentials: 'same-origin', cache: 'no-store' })
      .then(function (r) {
        if (r.status === 401) { throw new Error('auth'); }
        if (!r.ok) { throw new Error('http ' + r.status); }
        return r.json();
      })
      .then(function (data) {
        failures = 0;
        var stick = nearBottom();
        var empty = view.querySelector('.log-empty');
        if (empty && data.logs.length) empty.remove();
        data.logs.forEach(function (entry) { view.appendChild(line(entry)); after = entry.id; });
        if (stick) view.scrollTop = view.scrollHeight;
        if (statusEl) { statusEl.textContent = data.status_label; statusEl.className = 'status ' + data.status; }
        if (progressEl) progressEl.textContent = data.done + ' / ' + data.total + '대';
        if (barEl && data.total) barEl.style.width = Math.round(data.done / data.total * 100) + '%';
        if (!data.active) { setTimeout(function () { location.reload(); }, 1200); return; }
        setTimeout(poll, 2000);
      })
      .catch(function (err) {
        if (err.message === 'auth') { notice('로그인이 만료되었습니다. 새로고침 후 다시 로그인하세요.'); return; }
        failures += 1;
        if (failures === 3) notice('서버에 연결할 수 없습니다. 서버가 종료되었을 수 있습니다. 다시 연결을 시도합니다…');
        setTimeout(poll, Math.min(2000 * failures, 15000));
      });
  }
  view.scrollTop = view.scrollHeight;
  setTimeout(poll, 2000);
})();
