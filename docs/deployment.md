# Kubernetes Deployment

The platform is deployed inside a dedicated Kubernetes namespace.

## Resources Deployed
* **ConfigMap**: Stores database hosts and clustering modes.
* **Secrets**: Houses base64 encoded JWT tokens and private keys.
* **Deployment**: Launches Go Security Core nodes (configured with replica sets of 2).
* **LoadBalancer Service**: Directs external telemetry traffic to active pods.

```bash
# Apply the specification
kubectl apply -f deployment/kubernetes/k8s-spec.yaml
```
