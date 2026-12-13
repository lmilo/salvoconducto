# Laboratorio

Practica el flujo completo contra laboratorios locales, sin tocar un sistema real. El
laboratorio genera su propia autorización y su token de control: puedes recorrer de punta a
punta lo que en un encargo real depende del cliente.

Laboratorios: `juice-shop`, `dvwa`, `crapi`, `sembrada`.

```bash
salvoconducto llave nueva
lab=sembrada
salvoconducto lab up $lab                       # levanta los contenedores (rota la semilla)
id=$(salvoconducto lab autorizacion $lab)       # autorización de laboratorio lista
salvoconducto autorizacion documento $id
salvoconducto autorizacion firmada $id <archivo> --tipo manuscrita --declaracion "…"
salvoconducto control token $id && salvoconducto lab token $id && salvoconducto control verificar $id
salvoconducto plan $id
salvoconducto compuerta abrir $id
salvoconducto barrido $id --hasta-nivel 3
salvoconducto reporte $id --formato todos
salvoconducto bench $lab $id                     # recall y precisión contra la clave
salvoconducto lab down $lab
```

La **app sembrada** decide rutas y valores con una semilla que rota en cada `lab up`; su
clave se recalcula de la semilla y el hook del plugin no deja leerla. Es la única pensada
para medir sin que las soluciones estén publicadas.

En laboratorio, la compuerta confía en una CA propia (`lab.ca_lab`) para poder probar por
HTTPS (8443); con un cliente real verifica contra las CA públicas.
