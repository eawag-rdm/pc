/* Landing page: the scanner bed, section reveals, and the missing-recording fallback.
   The bed scans docs/demo/demo-package once and ends as pc's HTML report of it opens
   (static/demo/report.html); its texts are the ones pc prints for it. */
(function(){
  var d=document, $=function(i){return d.getElementById(i)};
  var calm=matchMedia('(prefers-reduced-motion:reduce)').matches;

  /* one entry per scan step, one per row of the report. a: archive, m: archive member, c: what each
     check reported, [f finding / wn warning, check, message, priority, rule]; the row's tags follow from c */
  var S=[
   {p:'9 files collected',kind:'LocalCollector',h:'<p>The collector has listed the files under <code>demo-package</code>. Nothing has been read yet.</p><p>Each step is one file or one archive member.</p>'},
   {p:'docs/report final (2).pdf',kind:'PDF',
    c:[['f','HasFileNameSpecialChars','File name contains invalid character: \'(\'','should','no-special-chars'],['wn','IsFreeOfKeywords','Content scan skipped: the PDF has no text (scanned images?).'],['wn','IsFreeOfSecrets','Secrets scan skipped: the PDF has no text (scanned images?).']],
    h:'<p>pc could not read text from this PDF, so its content was not scanned. Each content check gives a warning.</p>',
    x:'report final <mark>(</mark>2).pdf'},
   {p:'Messdaten_Zürichsee.csv',kind:'text, 5 lines',
    c:[['f','HasOnlyASCII','File name contains non-ASCII character: ü','should','ascii-names']],
    x:'Messdaten_Z<mark>ü</mark>richsee.csv'},
   {p:'raw.zip',a:1,kind:'zip archive',
    h:'<p>pc reads the member list first and runs the name checks on it. Then it reads the members one after another, within the size and memory limits.</p>'},
   {p:'ctd/cast 02 copy.csv',m:1,kind:'archive member, text',
    c:[['f','HasNoWhiteSpace','File name contains spaces.','should','no-whitespace']],
    x:'ctd/cast<mark> </mark>02<mark> </mark>copy.csv'},
   {p:'ctd/export_log.txt',m:1,kind:'archive member, text, 2 lines',
    c:[['f','IsFreeOfKeywords','Hardcoded file paths detected \'C:\\Users\\\'','should','sensitive-content'],['f','IsFreeOfKeywords','Administrative accounts detected \'admin\'','should','sensitive-content']],
    x:'<i>1</i>  Exported by <mark>admin</mark> from <mark>C:\\Users\\</mark>mbauer\\Desktop\\ctd\\export\n<i>2</i>  Instrument: SBE 19plus'},
   {p:'scripts/.Rhistory',kind:'text, 3 lines',
    c:[['f','IsValidName','File or Folder has an invalid name: .Rhistory','recommended','no-junk-files']],
    x:'disallowed_names = [\n  <mark>".Rhistory"</mark>, ".RData", "__pycache__", …\n]'},
   {p:'scripts/upload.py',kind:'text, 11 lines',
    c:[['f','IsFreeOfSecrets','Possible secret detected: github-pat (line 5)','must','secret-scan']],
    h:'<p>The token in this file is a fake, put there for the demo. pc names the kind of secret and the line. It never prints the secret itself.</p>',
    x:'<i>4</i>\n<i>5</i>  GITHUB_TOKEN = "<mark>ghp_…</mark>"\n<i>6</i>'},
   {p:'Repository',r:1,kind:'repository checks',
    c:[['f','HasReadme','No README.md, README.txt or README.html at the top level. Please add one.','must','readme-present']],
    h:'<p>The repository checks run once, on the whole package. This package has no readme, so <code>ReadMeContainsTOC</code> has nothing to compare.</p>'},
   /* the end: the panel of pc's HTML report for this package, as it opens (static/demo/report.html) */
   {p:'Overview',kind:'9 files collected',
    h:'<p>7 findings in 5 files, 1 finding for the package, 1 file with warnings, 0 files with errors.</p><p>Select a file on the left to see what pc found in it. Files that are fine are not shown.</p>'}
  ];
  var LAST=S.length-1, STEP=550, LBL={f:'finding',wn:'warning'}, F=[], K=[], f=0, k=0, AI=0, MN=0;
  var RANK={must:0,should:1,recommended:2}, PRI=['Must fix','Should fix','Recommended to fix'];
  function count(s,kind){return (s.c||[]).filter(function(c){return c[0]===kind}).length}
  S.forEach(function(s,i){f+=count(s,'f');k+=count(s,'wn');F[i]=f;K[i]=k;if(s.a)AI=i;if(s.m)MN++});

  var list=$('list'), rows=$('rows'), beam=$('beam'), insp=$('insp'), btn=[], arch, fold, cur=-1, timer=null, done=false, open=true;
  if(list){
  $('bed').style.setProperty('--step',STEP+'ms');
  function esc(s){return s.replace(/&/g,'&amp;').replace(/</g,'&lt;')}
  /* as the report: findings in the colour of the most urgent one, then warning */
  function tagsOf(cs){
    var n=0, w=0, t=9;
    cs.forEach(function(c){if(c[0]==='f'){n++;t=Math.min(t,RANK[c[3]])}else if(c[0]==='wn')w++});
    return (n?'<span class="tg f p'+t+'" title="Most urgent: '+PRI[t]+'">'+n+' finding'+(n>1?'s':'')+'</span>':'')+(w?'<span class="tg wn">warning</span>':'');
  }
  /* the archive: its members when unfolded, their tags summed when folded */
  function tags(i){
    var s=S[i];
    if(!s.a)return tagsOf(s.c);
    if(open)return '<span class="tg op">'+MN+' members</span>';
    return tagsOf(S.filter(function(m){return m.m}).reduce(function(all,m){return all.concat(m.c)},[]));
  }
  function mk(i){
    var s=S[i], li=d.createElement('li'); li.className='row q'+(s.m?' mem':s.a?' arc':s.r?' repo':'');
    li.innerHTML=(s.a?'<button type="button" class="fold" aria-label="'+MN+' members of '+s.p+'" title="'+MN+' members of '+s.p+'">\u25B8</button>':'')+
      '<button type="button"><span class="pth">'+esc(s.p)+'</span><span class="tgs">'+tags(i)+'</span></button>';
    btn[i]=li.querySelector('button:not(.fold)'); btn[i].addEventListener('click',function(){finish();pick(i)});
    return li;
  }
  for(var i=1;i<LAST;i++){
    var li=mk(i);
    if(S[i].a){arch=li;fold=li.querySelector('.fold');var w=d.createElement('div');w.className='mems';w.appendChild(d.createElement('ol'));li.appendChild(w)}
    if(S[i].m)arch.querySelector('ol').appendChild(li); else list.appendChild(li);
  }

  function place(){
    var y=0, r=rows.getBoundingClientRect();
    if(cur>=LAST)y=list.getBoundingClientRect().bottom-r.top-3;
    else if(cur>0)y=btn[cur].getBoundingClientRect().bottom-r.top-3;
    beam.style.transform='translateY('+Math.max(0,Math.round(y))+'px)';
  }
  function show(n){
    var s=S[n], h='<div class="in"><h3>'+esc(s.p)+'</h3><p class="kind">'+s.kind+'</p>'+(s.h||'');
    if(s.c){h+='<ul class="ck">';s.c.forEach(function(c){
      h+='<li class="'+c[0]+'"><i>'+LBL[c[0]]+'</i><div><b>'+c[1]+'</b>'+(c[3]?'<em class="pr p'+RANK[c[3]]+'">'+PRI[RANK[c[3]]]+'</em>':'')+
        (c[2]?'<span>'+esc(c[2])+'</span>':'')+(c[4]?'<span class="rl">Rules: '+c[4]+'</span>':'')+'</div></li>'});h+='</ul>'}
    if(s.x)h+='<pre class="ex">'+s.x+'</pre>';
    insp.innerHTML=h+'</div>';
  }
  function unfold(on){
    open=on; arch.classList.toggle('open',on); fold.textContent=on?'\u25BE':'\u25B8'; fold.setAttribute('aria-expanded',on);
    for(var i=AI+1;S[i].m;i++)btn[i].tabIndex=on?0:-1;
    btn[AI].querySelector('.tgs').innerHTML=tags(AI);
  }
  function go(n){
    cur=n;
    for(var i=1;i<LAST;i++){var c=btn[i].parentNode.classList;c.toggle('q',n<i);c.toggle('now',n===i)}
    unfold(n>=AI);
    show(n);
    var r=Math.min(n,LAST-1); $('cRows').innerHTML='<b>'+r+'</b>'+(r<LAST-1?' of '+(LAST-1):''); $('cFind').textContent=F[n]; $('cWarn').textContent=K[n];
    place(); setTimeout(place,STEP);
  }
  /* the end state is the report's overview, with the archive left open */
  function finish(){
    if(done)return; clearInterval(timer); done=true; go(LAST); rows.classList.add('done');
  }
  /* after the end a row shows its step, as a row of the report shows what pc found in it */
  function pick(i){
    btn.forEach(function(b,j){b.parentNode.classList.toggle('now',i===j)});
    show(i);
  }
  /* the fold sign turns what it shows at the click, also when the click ends the run */
  fold.addEventListener('click',function(){var on=!open;finish();unfold(on)});
  addEventListener('resize',place);
  if('ResizeObserver' in window)new ResizeObserver(place).observe(list);

  function run(){if(!done)timer=setInterval(function(){if(cur<LAST-1)go(cur+1);else finish()},STEP)}
  go(0);
  if(calm)finish();
  else if('IntersectionObserver' in window)new IntersectionObserver(function(e,o){
    if(e[0].isIntersecting){o.disconnect();setTimeout(run,900)}
  },{threshold:.35}).observe($('bed'));
  else run();
  }

  /* reveals and limit bars */
  var rv=d.querySelectorAll('.rv');
  if('IntersectionObserver' in window&&!calm){
    var io=new IntersectionObserver(function(es){es.forEach(function(e){if(e.isIntersecting){e.target.classList.add('in');io.unobserve(e.target)}})},{threshold:.05});
    rv.forEach(function(el){io.observe(el)});
  }else rv.forEach(function(el){el.classList.add('in')});

  /* output tabs: arrow keys move between tabs; #out-json etc. in the address opens that tab.
     The report's frame gets its address when its tab is first opened, so its animation starts then. */
  var tabs=[].slice.call(d.querySelectorAll('.outs [role=tab]'));
  function sel(i,focus){
    tabs.forEach(function(t,j){
      var on=i===j, p=$(t.getAttribute('aria-controls'));
      t.setAttribute('aria-selected',on); t.tabIndex=on?0:-1; p.hidden=!on;
      if(on)p.querySelectorAll('iframe[data-src]').forEach(function(f){f.src=f.getAttribute('data-src');f.removeAttribute('data-src')});
    });
    if(focus)tabs[i].focus();
  }
  tabs.forEach(function(t,i){
    t.addEventListener('click',function(){sel(i)});
    t.addEventListener('keydown',function(e){
      var n=e.key==='ArrowRight'?i+1:e.key==='ArrowLeft'?i-1:e.key==='Home'?0:e.key==='End'?tabs.length-1:-9;
      if(n===-9)return; e.preventDefault(); sel((n+tabs.length)%tabs.length,true);
    });
  });
  function fromHash(){
    var k=-1; tabs.forEach(function(t,i){if('#'+t.getAttribute('aria-controls')===location.hash)k=i});
    if(k<0)return false; sel(k); $('output').scrollIntoView(); return true;
  }
  if(tabs.length){if(!fromHash())sel(0);addEventListener('hashchange',fromHash)}

  /* missing recording */
  var shot=$('shot'), img=shot&&shot.querySelector('img');
  function gone(){shot.classList.add('none')}
  if(img){img.addEventListener('error',gone); if(img.complete&&!img.naturalWidth)gone();}
})();
