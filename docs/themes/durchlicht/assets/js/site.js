/* Shared: copy buttons and the reading-position bar at the top of the page. */
(function(){
  var d=document;
  d.documentElement.classList.add('js');
  d.querySelectorAll('.copy').forEach(function(b){
    b.addEventListener('click',function(){
      var text=b.parentNode.querySelector('code').textContent;
      function done(ok){b.textContent=ok?'Copied':'Press Ctrl+C';setTimeout(function(){b.textContent='Copy'},1600)}
      function legacy(){var t=d.createElement('textarea');t.value=text;t.style.position='fixed';t.style.opacity='0';d.body.appendChild(t);t.select();var ok=false;try{ok=d.execCommand('copy')}catch(e){}d.body.removeChild(t);done(ok)}
      if(navigator.clipboard&&navigator.clipboard.writeText)navigator.clipboard.writeText(text).then(function(){done(true)},legacy); else legacy();
    });
  });
  var pl=d.getElementById('plamp'), tick=false;
  function lamp(){tick=false;var m=d.documentElement.scrollHeight-innerHeight;pl.style.transform='scaleX('+(m>0?Math.min(1,scrollY/m):0)+')'}
  if(pl){addEventListener('scroll',function(){if(!tick){tick=true;requestAnimationFrame(lamp)}},{passive:true});lamp()}
})();
