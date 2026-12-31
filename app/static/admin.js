
const $=id=>document.getElementById(id);let allSources=[],filtered=[],selected=new Set(),page=1,collectorRunning=false,toastTimer;
function token(){return localStorage.getItem('hkmtv_token')||''}
function toast(msg,error=false){let t=$('toast');t.textContent=msg;t.className='toast show'+(error?' error':'');clearTimeout(toastTimer);toastTimer=setTimeout(()=>t.className='toast',2600)}
async function api(path,method='GET',body){let r=await fetch(path,{method,headers:{'Content-Type':'application/json','X-Admin-Token':token()},body:body===undefined?undefined:JSON.stringify(body)});let d=await r.json().catch(()=>({detail:r.statusText}));if(!r.ok)throw Error(d.detail||r.statusText);return d}
function esc(v){return String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function switchTab(name){document.querySelectorAll('.tab').forEach(x=>x.classList.toggle('active',x.dataset.tab===name));document.querySelectorAll('.view').forEach(x=>x.classList.toggle('active',x.id===name));if(name==='channels')loadSources();if(name==='collector'){loadCollector();loadCollectorStatus()}}
document.querySelectorAll('.tab').forEach(x=>x.addEventListener('click',()=>switchTab(x.dataset.tab)));
function saveToken(){localStorage.setItem('hkmtv_token',$('token').value.trim());$('token').value='';refreshAuth();loadAll();toast('令牌已保存')}
function logout(){localStorage.removeItem('hkmtv_token');refreshAuth();$('loginState').textContent='已退出';toast('已退出登录')}
function refreshAuth(){let ok=!!token();$('authState').className=ok?'auth logged':'auth';$('authState').textContent=ok?'已登录':'未登录';$('loginState').textContent=ok?'已登录 · 令牌已保存在本机':'未登录';$('tokenEntry').classList.toggle('hide',ok)}
function urlFor(mode){let duplicates=$('playlistDuplicates')?.value||'all',grace=$('playlistGrace')?.checked?'&grace=1':'';return location.origin+'/playlist.m3u?mode='+mode+'&duplicates='+duplicates+grace}
async function copyLink(mode){try{await navigator.clipboard.writeText(urlFor(mode));toast((mode==='direct'?'直连':'代理')+'订阅地址已复制')}catch(e){toast('复制失败，请手动复制：'+urlFor(mode),true)}}
function statusType(s){if(s.auto_disabled||s.status==='连续失败停用'||!s.enabled)return'off';if(s.status==='分片可访问')return'good';if(s.status==='复检失败')return'warn';if(s.status==='检测失败')return'bad';return'unknown'}
function statusHtml(s){let t=statusType(s),label=t==='good'?'分片可访问':t==='off'?(s.auto_disabled||s.status==='连续失败停用'?'自动停用':'已停用'):t==='bad'?s.status:'待检测';return '<span class="status '+t+'" title="点击查看最后错误" onclick="showError('+s.id+')"><i class="dot"></i>'+esc(label)+'</span>'}
async function loadSources(){try{allSources=await api('/api/sources');renderSummary();applyFilters()}catch(e){if(e.message.includes('管理令牌未配置或不正确')){localStorage.removeItem('hkmtv_token');refreshAuth()}toast(e.message,true)}}
function renderSummary(){let a=allSources;$('totalN').textContent=a.length;$('availableN').textContent=a.filter(x=>x.status==='分片可访问').length;$('failedN').textContent=a.filter(x=>['检测失败','复检失败'].includes(x.status)).length;$('disabledN').textContent=a.filter(x=>x.auto_disabled||x.status==='连续失败停用').length}
function applyFilters(){let q=$('search').value.trim().toLowerCase(),reg=$('regionFilter').value,st=$('statusFilter').value,en=$('enabledFilter').value;filtered=allSources.filter(s=>(!q||s.name.toLowerCase().includes(q))&&(!reg||s.region===reg)&&(!st||statusType(s)===st)&&(!en||String(Number(s.enabled))===en));let sort=$('sortBy').value;filtered.sort((a,b)=>sort==='latency'?(a.latency_ms??1e12)-(b.latency_ms??1e12):sort==='checked'?String(b.last_check||'').localeCompare(String(a.last_check||'')):sort==='failures'?(b.failure_count||0)-(a.failure_count||0):a.name.localeCompare(b.name,'zh-CN'));page=1;renderChannels()}
function time(v){if(!v)return'—';let d=new Date(v);return isNaN(d)?v:d.toLocaleString()}
function channelActions(s){return '<div class="rowactions"><button class="secondary" onclick="checkOne('+s.id+')">检测</button><button class="ghost" onclick="openEdit('+s.id+')">编辑</button><button class="ghost" onclick="toggleSource('+s.id+','+(!s.enabled)+')">'+(s.enabled?'停用':'启用')+'</button><button class="danger" onclick="del('+s.id+')">删除</button></div>'}
function renderChannels(){let size=Number($('pageSize').value),pages=Math.max(1,Math.ceil(filtered.length/size));page=Math.min(page,pages);let items=filtered.slice((page-1)*size,page*size);$('pageInfo').textContent='共 '+filtered.length+' 条 · 第 '+page+' / '+pages+' 页';$('rows').innerHTML=items.map(s=>'<tr><td><input type="checkbox" style="width:auto" '+(selected.has(s.id)?'checked':'')+' onchange="selectOne('+s.id+',this.checked)"></td><td>'+esc(s.name)+'</td><td>'+esc(s.region)+'</td><td>'+statusHtml(s)+'</td><td>'+(s.latency_ms??'—')+' ms</td><td>'+esc(s.resolution||'—')+'</td><td>'+(s.failure_count||0)+'</td><td>'+(s.success_rate_7d==null?'暂无':s.success_rate_7d+'% ('+s.checks_7d+'次)')+'</td><td>'+esc(time(s.last_check))+'</td><td>'+channelActions(s)+'</td></tr>').join('');$('channelCards').innerHTML=items.map(s=>'<article class="channel-card"><div class="channel-head"><b>'+esc(s.name)+'</b>'+statusHtml(s)+'</div><div class="channel-meta">'+esc(s.region)+' · '+(s.latency_ms??'—')+' ms · '+esc(s.resolution||'未知分辨率')+'<br>连续失败 '+(s.failure_count||0)+' 次 · 近 7 日成功率 '+(s.success_rate_7d==null?'暂无':s.success_rate_7d+'% ('+s.checks_7d+'次)')+'<br>'+esc(time(s.last_check))+'<br>'+(s.enabled?'已启用':'已停用')+'</div>'+channelActions(s)+'<label class="inline" style="margin-top:10px"><input type="checkbox" style="width:auto" '+(selected.has(s.id)?'checked':'')+' onchange="selectOne('+s.id+',this.checked)"> 选择</label></article>').join('')||'<div class="empty">还没有频道，点击“立即收集”或手动添加。</div>';let ids=items.map(x=>x.id);$('selectAll').checked=ids.length>0&&ids.every(x=>selected.has(x))}
function changePage(n){let pages=Math.max(1,Math.ceil(filtered.length/Number($('pageSize').value)));page=Math.max(1,Math.min(pages,page+n));renderChannels()}
function selectOne(id,on){on?selected.add(id):selected.delete(id);renderChannels()}
function toggleAll(on){let size=Number($('pageSize').value),items=filtered.slice((page-1)*size,page*size);items.forEach(s=>on?selected.add(s.id):selected.delete(s.id));renderChannels()}
function selectedIds(){return [...selected]}
function showBulkResults(action,d){let items=d.results||[],ok=items.filter(x=>action==='check'?x.status==='分片可访问':!x.error&&x.status!=='频道不存在'),bad=items.filter(x=>!ok.includes(x));$('bulkResultSummary').textContent='成功 '+ok.length+' 项 · 失败 '+bad.length+' 项'+(action==='check'?' · 自动停用 '+(d.auto_disabled||0)+' 项':'');$('bulkResultItems').innerHTML=items.map(x=>'<div class="feed"><b>频道 #'+esc(x.id)+'</b><span style="color:'+(x.status==='分片可访问'||x.status==='已启用'||x.status==='已停用'||x.status==='已删除'?'var(--green)':'var(--red)')+'">'+esc(x.status||'失败')+(x.error?'：'+esc(x.error):'')+'</span></div>').join('')||'没有返回逐项结果';$('bulkResultDialog').showModal()}
async function runBulk(){let action=$('bulkAction').value,ids=selectedIds();if(!action)return toast('请先选择批量操作',true);if(!ids.length)return toast('请先勾选频道',true);if(action==='headers'){switchTab('settings');$('bulkUA').focus();return toast('请求头可应用到所选 '+ids.length+' 个频道')}if(action==='delete'&&!confirm('确定删除选中的 '+ids.length+' 个频道？此操作不可撤销。'))return;try{let d=await api('/api/sources/bulk','POST',{action,source_ids:ids});selected.clear();showBulkResults(action,d);await loadSources()}catch(e){toast(e.message,true)}}
async function toggleSource(id,enabled){try{await api('/api/sources/'+id+'/enabled','POST',{enabled});toast(enabled?'频道已启用':'频道已停用');await loadSources()}catch(e){toast(e.message,true)}}
function openEdit(id){let s=allSources.find(x=>x.id===id);if(!s)return;$('editId').value=id;$('editName').value=s.name;$('editRegion').value=s.region;$('editUrl').value=s.url;$('editLogo').value=s.logo||'';$('editUA').value=s.user_agent||'';$('editReferer').value=s.referer||'';$('editHosts').value=(s.allowed_hosts||[]).join(',');$('editEnabled').checked=!!s.enabled;$('editDialog').showModal()}
async function saveEdit(){let id=Number($('editId').value);try{await api('/api/sources/'+id,'PUT',{name:$('editName').value,region:$('editRegion').value,url:$('editUrl').value,logo:$('editLogo').value,user_agent:$('editUA').value,referer:$('editReferer').value,allowed_hosts:$('editHosts').value,enabled:$('editEnabled').checked});$('editDialog').close();toast('频道信息已更新');await loadSources()}catch(e){toast(e.message,true)}}
async function addSource(){try{await api('/api/sources','POST',{name:$('newName').value,region:$('newRegion').value,url:$('newUrl').value,logo:$('newLogo').value,user_agent:$('newUA').value,referer:$('newReferer').value,allowed_hosts:$('newHosts').value});['newName','newUrl','newLogo','newUA','newReferer','newHosts'].forEach(k=>$(k).value='');toast('频道已添加，等待检测');await loadSources()}catch(e){toast(e.message,true)}}
async function checkOne(id){try{let d=await api('/api/sources/'+id+'/check','POST');toast(d.status+(d.error?'：'+d.error:''),d.status!=='分片可访问');await loadSources()}catch(e){toast(e.message,true)}}
async function checkAll(){let b=$('checkTop');b.disabled=true;b.textContent='启动中…';$('checkProgressPanel').classList.remove('hide');try{await api('/api/check-all','POST');toast('检测任务已启动');await pollCheckAll()}catch(e){toast(e.message,true);b.disabled=false;b.textContent='检测全部'}}
async function pollCheckAll(){while(true){let d=await api('/api/check-all/status');let pct=d.total?Math.round(d.completed/d.total*100):100;$('checkProgressBar').style.width=pct+'%';$('checkProgressText').textContent=d.running?'检测进度 '+d.completed+' / '+d.total:(d.cancelled?'检测已取消':'检测完成');$('checkProgressDetail').textContent='可用 '+d.available+' · 失败 '+d.failed+' · 自动停用 '+d.auto_disabled+(d.cancelled?' · 未完成 '+Math.max(0,d.total-d.completed):'');$('checkTop').disabled=!!d.running;$('checkTop').textContent=d.running?'检测中…':'检测全部';$('cancelCheckBtn').disabled=!d.running;if(!d.running){await loadSources();let reasons=(d.errors||[]).slice(0,3).map(x=>'#'+x.id+' '+(x.error||x.status)).join('；');toast((d.cancelled?'已取消':'检测完成')+'：已检查 '+d.completed+'/'+d.total+'，可用 '+d.available+'，失败 '+d.failed+'，自动停用 '+d.auto_disabled+(reasons?'。失败原因：'+reasons:''),d.failed>0);break}await new Promise(resolve=>setTimeout(resolve,900))}}
async function cancelCheckAll(){try{await api('/api/check-all/cancel','POST');$('cancelCheckBtn').disabled=true;toast('已请求取消，正在结束当前检测')}catch(e){toast(e.message,true)}}
async function del(id){if(!confirm('确定删除这个频道？'))return;try{await api('/api/sources/'+id,'DELETE');selected.delete(id);toast('频道已删除');await loadSources()}catch(e){toast(e.message,true)}}
function showError(id){let s=allSources.find(x=>x.id===id);if(s)toast(s.last_error?'最近错误：'+s.last_error:'暂无错误记录')}
async function applyBulkHeaders(){let p={},ids=selectedIds();if($('bulkUA').value.trim())p.user_agent=$('bulkUA').value;if($('bulkReferer').value.trim())p.referer=$('bulkReferer').value;if(!Object.keys(p).length)return toast('请至少填写一个请求头',true);if(ids.length)p.source_ids=ids;try{let d=await api('/api/sources/bulk-headers','POST',p);toast('已更新 '+d.updated+' 个频道请求头');$('bulkUA').value='';$('bulkReferer').value=''}catch(e){toast(e.message,true)}}
async function loadProbeSettings(){try{let d=await api('/api/settings');$('probeTimeout').value=d.timeout_seconds;$('probeRetries').value=d.retries;$('probeDelay').value=d.retry_delay_ms;$('probeSegments').value=d.segment_samples;$('failureThreshold').value=d.failure_threshold;await loadRegionRules()}catch(e){toast(e.message,true)}}
async function loadRegionRules(){try{let rules=await api('/api/region-rules');$('regionRules').value=rules.map(x=>x.keyword+'='+x.region).join('\n')}catch(e){toast(e.message,true)}}
async function saveRegionRules(){try{let rules=$('regionRules').value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean).map(line=>{let i=line.lastIndexOf('=');if(i<=0)throw Error('规则格式错误：'+line);return {keyword:line.slice(0,i).trim(),region:line.slice(i+1).trim()}});let d=await api('/api/region-rules','POST',{rules});toast('已保存 '+d.count+' 条地区映射规则')}catch(e){toast(e.message,true)}}
async function saveProbeSettings(){try{let p={timeout_seconds:Number($('probeTimeout').value),retries:Number($('probeRetries').value),retry_delay_ms:Number($('probeDelay').value),segment_samples:Number($('probeSegments').value),failure_threshold:Number($('failureThreshold').value)};await api('/api/settings','POST',p);toast('探测策略已保存')}catch(e){toast(e.message,true)}}
async function addFeed(){try{await api('/api/collector/feeds','POST',{name:$('feedname').value,url:$('feedurl').value,region:$('feedregion').value});$('feedname').value='';$('feedurl').value='';toast('收集来源已添加');await loadCollector()}catch(e){toast(e.message,true)}}
async function toggleFeed(id,enabled){try{await api('/api/collector/feeds/'+id+'/enabled','POST',{enabled});toast(enabled?'来源已启用':'来源已停用');await loadCollector()}catch(e){toast(e.message,true)}}
async function delFeed(id){if(!confirm('删除这个收集来源？'))return;try{await api('/api/collector/feeds/'+id,'DELETE');toast('来源已删除');await loadCollector()}catch(e){toast(e.message,true)}}
async function loadCollector(){try{let fs=await api('/api/collector/feeds');$('feeds').innerHTML=fs.map(f=>'<div class="feed"><div><b>'+esc(f.name)+'</b><div class="muted">'+(f.source_type==='discovery'?'发现源':'固定源')+' · '+esc(f.region)+' · 上次运行 '+esc(time(f.last_run))+' · 新增 '+(f.last_count||0)+' · 连续失败 '+(f.failure_count||0)+(f.auto_disabled?' · <span style="color:var(--red)">自动停用</span>':'')+(f.last_error?'<br><span style="color:var(--red)">'+esc(f.last_error)+'</span>':'')+'</div></div><div class="rowactions"><button class="ghost" onclick="toggleFeed('+f.id+','+(!f.enabled)+')">'+(f.enabled?'停用':'启用')+'</button><button class="danger" onclick="delFeed('+f.id+')">删除</button></div></div>').join('')||'暂无收集来源'}catch(e){$('feeds').textContent=e.message}}
async function loadCollectorSettings(){try{$('intervalDays').value=(await api('/api/collector/settings')).interval_days}catch(e){}}
async function saveCollectorSettings(){try{let days=Number($('intervalDays').value);if(!Number.isInteger(days)||days<1||days>365)throw Error('请输入 1 至 365 的整数天');await api('/api/collector/settings','POST',{interval_days:days});toast('自动扫描间隔已保存');await loadCollectorStatus()}catch(e){toast(e.message,true)}}
function fmt(v){return v?new Date(v).toLocaleString():'暂无'}
function stageIndex(s){let x=String(s||'').toLowerCase();if(x.includes('扫描固定来源')||x.includes('扫描来源'))return 1;if(x.includes('搜索公开网页')||x.includes('发现'))return 0;if(x.includes('检测可用性')||x.includes('候选')||x.includes('清单'))return 2;if(x.includes('第三层')||x.includes('分片')||x.includes('健康'))return 3;if(x.includes('完成'))return 4;return -1}
async function loadCollectorStatus(){try{let d=await api('/api/collector/status');collectorRunning=!!d.running;$('collectBtn').disabled=collectorRunning;$('collectBtn').textContent=collectorRunning?'运行中…':'立即收集';$('collectTop').disabled=collectorRunning;$('collectTop').textContent=collectorRunning?'收集中…':'立即收集';let ix=stageIndex(d.stage);$('progressBar').style.width=collectorRunning?Math.max(8,(ix+1)*20)+'%':(d.finished_at?'100%':'0%');$('stageSteps').innerHTML=['发现','扫描来源','清单检测','分片检测','完成'].map((x,i)=>'<span class="step '+(i<ix?'done':i===ix?'active':!collectorRunning&&d.finished_at?'done':'')+'">'+x+'</span>').join('');let h='<b>状态：</b> '+(d.running?'<span style="color:var(--green)">运行中</span>':'空闲')+' · <b>当前阶段：</b> '+esc(d.stage||'—')+'<br><b>开始：</b> '+fmt(d.started_at)+' · <b>最近完成：</b> '+fmt(d.finished_at)+'<br><b>下次自动扫描：</b> '+fmt(d.next_run)+' · <b>间隔：</b> '+d.interval_days+' 天';if(d.last_error)h+='<br><span style="color:var(--red)">'+esc(d.last_error)+'</span>';$('collectorStatus').innerHTML=h;$('overviewCollect').textContent=d.last_result?'最近完成 '+fmt(d.finished_at)+'；新增频道 '+(d.last_result.added||0)+'；分片通过 '+((d.last_result.health_check||{}).available||0)+'；失败 '+((d.last_result.health_check||{}).failed||0):'暂无收集记录';let r=d.last_result||{},disc=r.discovery||{},hc=r.health_check||{};let discoveryLabel=disc.skipped?'已跳过发现':disc.status==='failed'?'发现失败':disc.status==='partial'?'部分发现失败':'发现已完成';if(d.last_result){h+='<br><b>自动发现：</b> '+discoveryLabel+' · 新发现 '+(disc.discovered||0)+' 个来源'+(disc.reason?' · '+esc(disc.reason):'')}$('collectorStatus').innerHTML=h;$('foundN').textContent=disc.new_sources||0;$('addedN').textContent=r.added||0;$('passedN').textContent=hc.available??r.available??0;$('collectFailedN').textContent=hc.failed||0;$('autoDisabledN').textContent=hc.auto_disabled||0;let errors=(r.results||[]).filter(x=>x.error),channelErrors=hc.errors||[];let discoveryErrors=disc.errors||[];$('collectFailureList').innerHTML=[...errors.map(x=>'<div class="feed"><b>'+esc(x.feed_id?'来源 #'+x.feed_id:'来源')+'</b><span style="color:var(--red)">'+esc(x.error)+'</span></div>'),...channelErrors.map(x=>'<div class="feed"><b>频道 #'+esc(x.id)+'</b><span style="color:var(--red)">'+esc(x.error)+'</span></div>'),...discoveryErrors.map(x=>'<div class="feed"><b>自动发现</b><span style="color:var(--red)">'+esc(x)+'</span></div>')].join('')||'暂无失败记录';$('collectFailures').classList.toggle('hide',!errors.length&&!channelErrors.length&&!discoveryErrors.length)}catch(e){$('collectorStatus').textContent=e.message}}
async function collectNow(){let b=$('collectBtn');b.disabled=true;b.textContent='运行中…';$('collectTop').disabled=true;try{await api('/api/collector/run','POST',{mode:$('collectMode').value});toast('收集任务已启动');}catch(e){toast(e.message,true)}finally{await loadCollectorStatus();await loadCollector();await loadSources()}}
async function loadVersion(){try{let d=await fetch('/api/version').then(r=>r.json());$('appVersion').textContent='版本 '+(d.build_short||d.version)}catch(e){$('appVersion').textContent='版本未知'}}
async function loadAll(){await loadVersion();await loadSources();await loadProbeSettings();await loadCollectorSettings();await loadCollector();await loadCollectorStatus();try{let d=await api('/api/check-all/status');if(d.running){$('checkProgressPanel').classList.remove('hide');$('checkTop').disabled=true;$('checkTop').textContent='检测中…';pollCheckAll()}}catch(e){}}
function updateSubscriptionUrls(){$('directUrl').textContent=urlFor('direct');$('proxyUrl').textContent=urlFor('proxy')}
$('playlistDuplicates').addEventListener('change',updateSubscriptionUrls);$('playlistGrace').addEventListener('change',updateSubscriptionUrls);
refreshAuth();updateSubscriptionUrls();loadAll();setInterval(loadCollectorStatus,4000);


async function importM3UText(){
  const content=$('m3uImportText').value;
  if(!content.trim()){toast('请先粘贴 M3U 内容',true);return}
  const button=document.querySelector('button[onclick="importM3UText()"]');
  if(button)button.disabled=true;
  try{
    const result=await api('/api/sources/import-m3u','POST',{
      content,
      fallback_region:$('m3uFallbackRegion').value
    });
    $('m3uImportResult').textContent='解析 '+result.parsed+' 条；新增 '+result.added+' 条；重复 '+result.duplicates+' 条；无效 '+result.invalid+' 条。';
    if(result.errors?.length){
      $('m3uImportResult').textContent+=' 示例错误：'+result.errors.slice(0,3).map(x=>x.name+': '+x.reason).join('；');
    }
    toast('M3U 导入完成：新增 '+result.added+' 条');
    await loadSources();
  }catch(e){toast(e.message,true);$('m3uImportResult').textContent=e.message}
  finally{if(button)button.disabled=false}
}
async function exportChannelsJSON(){
  try{
    const data=await api('/api/sources/export');
    const blob=new Blob([JSON.stringify(data,null,2)],{type:'application/json;charset=utf-8'});
    const url=URL.createObjectURL(blob);
    const a=document.createElement('a');
    a.href=url;a.download='hkmtv-channels-'+new Date().toISOString().slice(0,10)+'.json';
    document.body.appendChild(a);a.click();a.remove();URL.revokeObjectURL(url);
    toast('已导出 '+data.count+' 个频道');
  }catch(e){toast(e.message,true)}
}


async function importChannelsJSON(){
  const file=$('jsonImportFile').files?.[0];
  if(!file){toast('请先选择 JSON 备份文件',true);return}
  if(file.size>2*1024*1024){toast('JSON 备份不能超过 2 MB',true);return}
  try{
    const data=JSON.parse(await file.text());
    if(!Array.isArray(data.sources))throw Error('JSON 备份缺少 sources 频道数组');
    if(data.sources.length>5000)throw Error('单次最多导入 5000 个频道');
    const result=await api('/api/sources/import-json','POST',data);
    $('m3uImportResult').textContent='JSON 解析 '+result.parsed+' 条；新增 '+result.added+' 条；重复 '+result.duplicates+' 条；无效 '+result.invalid+' 条。';
    if(result.errors?.length)$('m3uImportResult').textContent+=' 示例错误：'+result.errors.slice(0,3).map(x=>x.name+': '+x.reason).join('；');
    toast('JSON 恢复完成：新增 '+result.added+' 条');
    await loadSources();
  }catch(e){toast(e.message,true);$('m3uImportResult').textContent=e.message}
}
