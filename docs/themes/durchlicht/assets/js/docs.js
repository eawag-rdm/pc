/* Docs pages: collapsed navigation on small screens, the marker in the table of
   contents, and the include-pattern tester. */
(function(){
  var d=document;
  function esc(s){return s.replace(/&/g,'&amp;').replace(/</g,'&lt;')}

  if(matchMedia('(max-width:760px)').matches)d.querySelectorAll('.side details,.toc details').forEach(function(x){x.removeAttribute('open')});

  /* reading position: the marker in the table of contents */
  var toc=d.getElementById('toc');
  if(toc){
    var links=[].slice.call(toc.querySelectorAll('a')), heads=links.map(function(a){return d.getElementById(decodeURIComponent(a.getAttribute('href').slice(1)))});
    var pin=d.createElement('span'); pin.className='pin'; pin.setAttribute('aria-hidden','true'); toc.appendChild(pin);
    var tick=false, last=-1;
    var onScroll=function(){
      tick=false;
      var m=d.documentElement.scrollHeight-innerHeight;
      var cur=0; heads.forEach(function(h,i){if(h&&h.getBoundingClientRect().top<140)cur=i});
      if(m>0&&scrollY>=m-2)cur=heads.length-1;
      if(cur===last)return; last=cur;
      links.forEach(function(a,i){a.classList.toggle('cur',i===cur);if(i===cur)a.setAttribute('aria-current','location');else a.removeAttribute('aria-current')});
      var a=links[cur]; pin.style.height=a.offsetHeight+'px'; pin.style.transform='translateY('+a.parentNode.offsetTop+'px)';
    };
    addEventListener('scroll',function(){if(!tick){tick=true;requestAnimationFrame(onScroll)}},{passive:true});
    addEventListener('resize',function(){last=-1;onScroll()});
    if(links.length)onScroll();
  }

  /* pattern tester */
  d.querySelectorAll('[data-try]').forEach(function(box){
    var pat=box.querySelector('input[type=text]'), out=box.querySelector('.out'), items=[].slice.call(box.querySelectorAll('ol li')), first=true;
    items.forEach(function(li){li.dataset.p=li.textContent.trim();var t=d.createElement('span');t.className='tg';li.appendChild(t)});
    function test(){
      var sub=box.querySelector('input[type=radio]:checked').value, re=null, n=0;
      try{re=new RegExp(pat.value)}catch(e){}
      items.forEach(function(li){
        var p=li.dataset.p, cut=sub==='name'?p.lastIndexOf('/')+1:0, s=p.slice(cut), m=re&&pat.value!==''?re.exec(s):null, h=cut?'<i>'+esc(p.slice(0,cut))+'</i>':'';
        var hit=re&&(pat.value===''||m);
        if(m&&m[0].length)h+=esc(s.slice(0,m.index))+'<mark>'+esc(m[0])+'</mark>'+esc(s.slice(m.index+m[0].length)); else h+=esc(s);
        li.firstElementChild.innerHTML=h; li.className=hit?'yes':'no'; li.lastChild.textContent=hit?'selected':'not selected'; if(hit)n++;
      });
      if(first){first=false;return}
      out.className='out'+(re?'':' err');
      out.textContent=!re?'This pattern does not compile. pc would refuse to load the rule.':
        pat.value===''?'An empty include list selects every file.':
        n+' of '+items.length+' files selected. The pattern is tested against the '+(sub==='name'?'file name; the folder part, shown grey, is ignored.':'whole path.')+' This demo uses your browser\'s regex engine; pc uses RE2.';
    }
    pat.addEventListener('input',test);
    box.querySelectorAll('input[type=radio]').forEach(function(r){r.addEventListener('change',test)});
    test();
  });
})();
