# Lab

Practise the whole flow against local labs, without touching a real system. The lab issues
its own authorisation and control token, so you can walk end to end what in a real
engagement depends on the client.

Labs: `juice-shop`, `dvwa`, `crapi`, `sembrada`.

```bash
salvoconducto llave nueva
lab=sembrada
salvoconducto lab up $lab                       # starts the containers (rotates the seed)
id=$(salvoconducto lab autorizacion $lab)       # lab authorisation, ready
salvoconducto autorizacion documento $id
salvoconducto autorizacion firmada $id <file> --tipo manuscrita --declaracion "…"
salvoconducto control token $id && salvoconducto lab token $id && salvoconducto control verificar $id
salvoconducto plan $id
salvoconducto compuerta abrir $id
salvoconducto barrido $id --hasta-nivel 3
salvoconducto reporte $id --formato todos
salvoconducto bench $lab $id                     # recall and precision against the key
salvoconducto lab down $lab
```

The **seeded app** (`sembrada`) decides paths and values from a seed that rotates on each
`lab up`; its key is recomputed from the seed and the plugin hook keeps you from reading it.
It is the only lab meant for measuring without published solutions.

In a lab, the gate trusts a lab-only CA (`lab.ca_lab`) so it can test over HTTPS (8443);
against a real client it verifies against the public CAs.
