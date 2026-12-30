# Furcate and Praecise

Praecise stewards the open Furcate project. FurcateOS runs on dedicated
machines. The hosted gateway, controller and worker also run on existing
hosts. The Apache-2.0 edition works without a commercial account.

[Praecise Engine](https://github.com/Praecise/praecise-engine) executes
models. Its open-source Cluster scheduler can select eligible inference
workers through the [optional gateway adapter](hosted/README.md#praecise-cluster).
Furcate controls site access and shared capacity. The operator decides
which workers may receive a request.

Rivier offers [Furcate Enterprise](https://furcate.rivier.ai/) for production
sites and [Rivier Stacks](https://stacks.rivier.ai/) to manage enrolled
machines and view assigned compute networks. These services are optional.
