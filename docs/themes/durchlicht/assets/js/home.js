/* Landing page: the scanner bed, section reveals, and the missing-recording fallback.
   The steps describe docs/demo/demo-package. The finding and skip texts are the ones
   pc prints for it (see static/demo/plain.txt). */
(function(){
  var d=document, $=function(i){return d.getElementById(i)};
  var calm=matchMedia('(prefers-reduced-motion:reduce)').matches;

  /* one entry per scan step. a: archive, m: archive member, nf/ns: findings and skips added */
  var S=[
   {p:'9 files collected',kind:'LocalCollector',h:'<p>The collector has listed the files under <code>demo-package</code>. Nothing has been read yet.</p><p>Press Play, drag the slider, or select a file. Each step is one file or one archive member.</p>'},
   {p:'docs/notes.txt',kind:'text, 1 line',tag:['ok','clean'],
    c:[['ok','HasOnlyASCII',''],['ok','IsFreeOfKeywords','']],
    h:'<p>The name checks read the file name. The keyword check reads the text and looks for the keywords of each <code>IsFreeOfKeywords</code> rule.</p>'},
   {p:'docs/report final (2).pdf',kind:'PDF',tag:['f','1 finding'],nf:1,ns:1,
    c:[['f','HasFileNameSpecialChars','File name contains invalid character: \'(\''],['sk','IsFreeOfKeywords','Content scan skipped: the PDF has no text (scanned images?).']],
    h:'<p>pc could not read text from this PDF. The file is listed as skipped. It is not counted as clean.</p>',
    x:'report final <mark>(</mark>2).pdf'},
   {p:'Messdaten_Zürichsee.csv',kind:'text, 5 lines',tag:['f','1 finding'],nf:1,
    c:[['f','HasOnlyASCII','File name contains non-ASCII character: ü'],['ok','IsFreeOfKeywords','']],
    x:'Messdaten_Z<mark>ü</mark>richsee.csv'},
   {p:'notes.txt',kind:'text, 2 lines',tag:['ok','clean'],
    c:[['ok','HasOnlyASCII',''],['ok','IsFreeOfKeywords','']]},
   {p:'profiles_2024.csv',kind:'text, 4 lines',tag:['ok','clean'],
    c:[['ok','HasOnlyASCII',''],['ok','IsFreeOfKeywords','']]},
   {p:'raw.zip',a:1,kind:'zip archive, 3 members',tag:['op','opened'],
    c:[['ok','HasOnlyASCII',''],['ok','IsFileNameTooLong','']],
    h:'<p>pc reads the member list first and runs the name checks on it. Then it reads the members one after another, within the size and memory limits.</p>'},
   {p:'ctd/cast 02 copy.csv',m:1,kind:'archive member, text',tag:['f','1 finding'],nf:1,
    c:[['f','HasNoWhiteSpace','File name contains spaces.'],['ok','IsFreeOfKeywords','']],
    x:'ctd/cast<mark> </mark>02<mark> </mark>copy.csv'},
   {p:'ctd/ctd_2024.csv',m:1,kind:'archive member, text',tag:['ok','clean'],
    c:[['ok','HasNoWhiteSpace',''],['ok','IsFreeOfKeywords','']]},
   {p:'ctd/export_log.txt',m:1,kind:'archive member, text, 2 lines',tag:['f','2 findings'],nf:2,
    c:[['f','IsFreeOfKeywords','Hardcoded file paths detected \'C:\\Users\\\''],['f','IsFreeOfKeywords','Administrative accounts detected \'admin\'']],
    x:'<i>1</i>  Exported by <mark>admin</mark> from <mark>C:\\Users\\</mark>mbauer\\Desktop\\ctd\\export\n<i>2</i>  Instrument: SBE 19plus'},
   {p:'scripts/.Rhistory',kind:'text, 3 lines',tag:['f','1 finding'],nf:1,
    c:[['f','IsValidName','File or Folder has an invalid name: .Rhistory'],['ok','IsFreeOfKeywords','']],
    x:'disallowed_names = [\n  <mark>".Rhistory"</mark>, ".RData", "__pycache__", …\n]'},
   {p:'scripts/clean_profiles.R',kind:'text, 4 lines',tag:['ok','clean'],
    c:[['ok','HasOnlyASCII',''],['ok','IsFreeOfKeywords','']]},
   {p:'scripts/upload.py',kind:'text, 11 lines',tag:['f','1 finding'],nf:1,
    c:[['f','IsFreeOfSecrets','Possible secret detected: github-pat (line 5)'],['ok','IsFreeOfKeywords','']],
    h:'<p>The token in this file is a fake, put there for the demo. pc names the kind of secret and the line. It never prints the secret itself.</p>',
    x:'<i>4</i>\n<i>5</i>  GITHUB_TOKEN = "<mark>ghp_…</mark>"\n<i>6</i>'},
   {p:'the package as a whole',kind:'repository checks',tag:['f','1 finding'],pk:1,
    c:[['f','HasReadme','No README.md, README.txt or README.html at the top level. Please add one.']],
    h:'<p>The repository checks run once, on the whole package. This package has no readme, so <code>ReadMeContainsTOC</code> has nothing to compare.</p>'},
   {p:'Scan finished',kind:'9 files, 3 archive members',
    h:'<p>7 findings in 5 files, 1 finding for the package, 1 file skipped.</p><p>The same result can be shown in the terminal view, printed as plain text or JSON, or written as an HTML report. Select any file on the left to see its step again.</p>'}
  ];
  var LAST=S.length-1, LBL={f:'finding',ok:'clean',sk:'skipped'}, F=[], K=[], f=0, k=0, AI=0;
  S.forEach(function(s,i){f+=s.nf||0;k+=s.ns||0;F[i]=f;K[i]=k;if(s.a)AI=i});

  var list=$('list'), rows=$('rows'), beam=$('beam'), insp=$('insp'), pos=$('pos'), play=$('play'), btn=[], arch;
  if(list){
  function esc(s){return s.replace(/&/g,'&amp;').replace(/</g,'&lt;')}
  function mk(i){
    var s=S[i], li=d.createElement('li'); li.className='row q'+(s.m?' mem':'');
    li.innerHTML='<button type="button"><span class="pth">'+esc(s.p)+'</span><span class="tg '+s.tag[0]+'">'+s.tag[1]+'</span></button>';
    btn[i]=li.firstChild; li.firstChild.addEventListener('click',function(){stop();go(i)});
    return li;
  }
  for(var i=1;i<LAST;i++){
    var li=mk(i);
    if(S[i].a){arch=li;var w=d.createElement('div');w.className='mems';w.appendChild(d.createElement('ol'));li.appendChild(w)}
    if(S[i].m)arch.querySelector('ol').appendChild(li); else list.appendChild(li);
  }
  pos.max=LAST;

  var cur=-1, timer=null;
  function place(){
    var y=0, r=rows.getBoundingClientRect();
    if(cur>=LAST)y=list.getBoundingClientRect().bottom-r.top-3;
    else if(cur>0)y=btn[cur].getBoundingClientRect().bottom-r.top-3;
    beam.style.transform='translateY('+Math.max(0,Math.round(y))+'px)';
  }
  function go(n){
    n=Math.max(0,Math.min(LAST,n)); if(n===cur)return; cur=n;
    for(var i=1;i<LAST;i++){
      var c=btn[i].parentNode.classList;
      c.toggle('q',n<i); c.toggle('now',n===i);
      btn[i].tabIndex=(S[i].m&&n<AI)?-1:0;
    }
    arch.classList.toggle('open',n>=AI);
    var s=S[n], h='<div class="in"><h3>'+esc(s.p)+'</h3><p class="kind">'+s.kind+'</p>'+(s.h||'');
    if(s.c){h+='<ul class="ck">';s.c.forEach(function(c){h+='<li class="'+c[0]+'"><i>'+LBL[c[0]]+'</i><div><b>'+c[1]+'</b>'+(c[2]?'<span>'+esc(c[2])+'</span>':'')+'</div></li>'});h+='</ul>'}
    if(s.x)h+='<pre class="ex">'+s.x+'</pre>';
    insp.innerHTML=h+'</div>';
    $('cDone').textContent=Math.min(n,LAST-2); $('cFind').textContent=F[n]; $('cSkip').textContent=K[n];
    pos.value=n; var t='Step '+n+' of '+LAST+': '+s.p; pos.setAttribute('aria-valuetext',t); $('lbl').textContent=t;
    place(); setTimeout(place,560);
  }
  function stop(){if(timer){clearInterval(timer);timer=null}play.textContent=cur>=LAST?'Replay':'Play'}
  function start(){
    if(cur>=LAST)go(0);
    play.textContent='Pause';
    timer=setInterval(function(){go(cur+1);if(cur>=LAST)stop()},1700);
  }
  play.addEventListener('click',function(){timer?stop():start()});
  $('again').addEventListener('click',function(){stop();go(0)});
  pos.addEventListener('input',function(){stop();go(+pos.value)});
  $('ctl').hidden=false;
  addEventListener('resize',place);
  if('ResizeObserver' in window)new ResizeObserver(place).observe(list);

  if(calm){go(LAST);stop()}
  else{
    go(0);
    var seen=false;
    if('IntersectionObserver' in window)new IntersectionObserver(function(e,o){
      if(e[0].isIntersecting&&!seen){seen=true;o.disconnect();setTimeout(function(){if(cur===0&&!timer)start()},900)}
    },{threshold:.35}).observe($('bed'));
    else start();
  }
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
