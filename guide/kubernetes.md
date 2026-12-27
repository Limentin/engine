# Kubernetes

In a cluster, a controller writes the configs. You describe what you want with the [Gateway API](https://gateway-api.sigs.k8s.io), and it runs gateways that do it. The [repository `kubernetes`](https://github.com/Limentin/kubernetes) has the Helm chart, examples, and a page about coming from Ingress NGINX.

```bash
kubectl apply --server-side \
  -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.1/standard-install.yaml
helm install limentin oci://ghcr.io/limentin/charts/limentin --namespace limentin --create-namespace
```

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: shop
spec:
  gatewayClassName: limentin
  listeners:
    - name: http
      port: 80
      protocol: HTTP
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: shop
spec:
  parentRefs:
    - name: shop
  rules:
    - backendRefs:
        - name: shop
          port: 8080
```

When something is wrong with an object, its status says what: `kubectl describe httproute shop`.
