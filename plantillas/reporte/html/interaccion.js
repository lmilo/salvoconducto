// Solo mejora lo que ya funciona sin JS: el filtro es CSS puro y los hallazgos están en el DOM.
(function () {
  'use strict';
  var plegables = function () {
    return Array.prototype.slice.call(document.querySelectorAll('details.hallazgo'));
  };

  // Al imprimir desde el navegador se despliega todo y luego se deja como estaba.
  var abiertosAlImprimir = [];
  window.addEventListener('beforeprint', function () {
    plegables().forEach(function (d) {
      if (!d.open) {
        d.open = true;
        abiertosAlImprimir.push(d);
      }
    });
  });
  window.addEventListener('afterprint', function () {
    abiertosAlImprimir.forEach(function (d) {
      d.open = false;
    });
    abiertosAlImprimir = [];
  });

  // Un enlace a un hallazgo plegado lo abre.
  var abrirDestino = function () {
    var id = decodeURIComponent(window.location.hash.slice(1));
    var el = id && document.getElementById(id);
    if (el && el.tagName === 'DETAILS') {
      el.open = true;
    }
  };
  window.addEventListener('hashchange', abrirDestino);
  abrirDestino();

  // «Desplegar todo» existe solo si hay JS: sin JS no aparece un botón muerto.
  var lugar = document.querySelector('[data-acciones]');
  if (lugar) {
    var boton = document.createElement('button');
    boton.type = 'button';
    boton.className = 'boton';
    var pintar = function () {
      var todos = plegables().every(function (d) {
        return d.open;
      });
      boton.textContent = todos ? 'Plegar todo' : 'Desplegar todo';
      return todos;
    };
    boton.addEventListener('click', function () {
      var abrir = !pintar();
      plegables().forEach(function (d) {
        d.open = abrir;
      });
      pintar();
    });
    document.addEventListener('toggle', pintar, true);
    pintar();
    lugar.appendChild(boton);
  }
})();
