// injected_monitor.js
// Executa no contexto da página (injetado ANTES de outros scripts pelo Playwright).
// Chama window.privAuditReport({ tipo: 'xxx', detalhe: ... }) que o script Python expõe.

(function(){
  function report(detalhe){
    try {
      if (window.privAuditReport) {
        // mantenha o payload pequeno e serializável
        window.privAuditReport({ ts: Date.now(), detalhe: detalhe, tipo: detalhe.tipo || 'unknown' });
      }
    } catch(e) { /* ignorar */ }
  }

  // instrumenta fetch
  try {
    const _fetch = window.fetch;
    window.fetch = function(...args){
      try { report({ tipo: 'network.fetch', url: args[0] }); } catch(e){}
      return _fetch.apply(this, args);
    };
  } catch(e){}

  // instrumenta XHR
  try {
    const XHR = window.XMLHttpRequest;
    const origOpen = XHR.prototipo.open;
    XHR.prototipo.open = function(method, url, ...rest){
      try { this.__priv_audit_url = url; } catch(e){}
      return origOpen.call(this, method, url, ...rest);
    };
    const origSend = XHR.prototipo.send;
    XHR.prototipo.send = function(body){
      try { report({ tipo: 'network.xhr', url: this.__priv_audit_url }); } catch(e){}
      return origSend.call(this, body);
    };
  } catch(e){}

  // instrumenta o getter/setter de document.cookie
  try {
    const proto = Document.prototipo;
    const cookieDesc = Object.getOwnPropertyDescriptor(proto, 'cookie') || Object.getOwnPropertyDescriptor(HTMLDocument.prototipo, 'cookie');
    if (cookieDesc && cookieDesc.configurable) {
      Object.defineProperty(document, 'cookie', {
        get: function(){
          try { report({ tipo: 'storage.cookie.read' }); } catch(e){}
          return cookieDesc.get.call(document);
        },
        set: function(v){
          try { report({ tipo: 'storage.cookie.write', value: String(v).slice(0,200) }); } catch(e){}
          return cookieDesc.set.call(document, v);
        }
      });
    }
  } catch(e){}

  // instrumenta localStorage
  try {
    const ogGet = Storage.prototipo.getItem;
    const ogSet = Storage.prototipo.setItem;
    Storage.prototipo.getItem = function(k){
      try { report({ tipo: 'storage.local.get', key: k }); } catch(e){}
      return ogGet.apply(this, arguments);
    };
    Storage.prototipo.setItem = function(k,v){
      try { report({ tipo: 'storage.local.set', key: k }); } catch(e){}
      return ogSet.apply(this, arguments);
    };
  } catch(e){}

  // instrumenta chamadas de fingerprint do canvas
  try {
    const proto = HTMLCanvasElement.prototipo;
    if (proto.toDataURL){
      const orig = proto.toDataURL;
      proto.toDataURL = function(){ try{ report({ tipo: 'fingerprint.canvas', action: 'toDataURL' }); }catch(e){}; return orig.apply(this, arguments); };
    }
    if (proto.toBlob){
      const orig2 = proto.toBlob;
      proto.toBlob = function(){ try{ report({ tipo: 'fingerprint.canvas', action: 'toBlob' }); }catch(e){}; return orig2.apply(this, arguments); };
    }
  } catch(e){}

  // geolocalização
  try {
    if (navigator.geolocation && navigator.geolocation.getCurrentPosition){
      const orig = navigator.geolocation.getCurrentPosition.bind(navigator.geolocation);
      navigator.geolocation.getCurrentPosition = function(suc, err, opt){
        try { report({ tipo: 'sensitive.geolocation.request' }); } catch(e){}
        return orig(suc, err, opt);
      };
    }
  } catch(e){}

  // getUserMedia
  try {
    if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia){
      const orig = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
      navigator.mediaDevices.getUserMedia = function(constraints){
        try { report({ tipo: 'sensitive.media.request', constraints: constraints }); } catch(e){}
        return orig(constraints);
      };
    }
  } catch(e){}

  try { report({ tipo: 'instrumentation.ready' }); } catch(e){}
})();