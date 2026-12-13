# Linux KVM / AI API

Linux x86-64 · kernel module · KVM · ioctl ABI · DeepSeek HTTPS API

## 1. Deployment requirements

**KVM must be enabled and `/dev/kvm` must be accessible to the application user.**
On a VPS, the provider must expose nested hardware virtualization. The
application requires KVM API version 12 and successful creation of an empty
VM descriptor before it makes an AI API request. There is no software
emulation fallback. Missing or inaccessible KVM stops the API bridge.

| Parameter | Target configuration |
|---|---|
| Hostname | `sandbox-01.example.net` (configurable) |
| Provider status | Running |
| Region / datacenter | Frankfurt / MC4 |
| Operating system | Debian 13 |
| Architecture | x86-64 |
| CPU | 2 vCPU |
| Memory | 4 GiB |
| KVM | **Enabled — mandatory** |
| Nested virtualization on VPS | Required |
| Public IPv4 / IPv6 | Configurable |
| Management console URL | Configurable |
| AI inference | Remote DeepSeek HTTPS API |

Operator-provided server panel snapshot:

| Metric | Value |
|---|---|
| Uptime | 12 h 18 min |
| CPU utilization | 4% |
| Memory usage | 3.0 / 4.0 GiB |
| Network RX / TX | 107 / 0 kbit/s |
| Disk read / write | 0 / 0 B/s |
| Chart window | 60 s |

The snapshot is descriptive metadata, not a live resource reading. Use
`server.example.json` as a template for private hostname, IP addresses and
console URL configuration. The remote model does not consume local inference
memory. Server metadata stays local; credentials belong in environment
variables, not the configuration or source tree.

## 2. Execution architecture

```text
DeepSeek HTTPS API (remote inference)
                ^
                | JSON / TLS
                v
Python API bridge (Ring 3)
                |
                | ioctl / fixed 64-byte ABI
                v
/dev/kernel_decision_gates
                |
                v
Linux kernel module (Ring 0)
                |
                v
12 scalar decision functions (C)

Mandatory deployment prerequisite:
KVM preflight -> /dev/kvm -> Linux KVM -> VT-x / AMD-V
```

The module executes in the target Linux kernel (guest Ring 0 on a VPS), not
in the provider's host kernel. KVM is a mandatory deployment prerequisite;
it does not accelerate the scalar functions. The package does not launch a
nested Linux guest. The bridge sends bounded, caller-supplied state to the
kernel and forwards its decision receipt to DeepSeek for advisory text.
Model output is not executed and does not grant kernel privileges.

## 3. Install on Debian 13

Use an administrator-controlled Linux machine with matching kernel headers
and permission to load external modules.

```sh
sudo apt update
sudo apt install build-essential linux-headers-$(uname -r) python3 unzip
unzip linux-kvm-ai-api-final.zip
cd linux-kvm-ai-api-final
cp server.example.json server.json
python3 kvm_preflight.py --server server.json
```

The preflight opens the character device `/dev/kvm` read/write, checks the
KVM API version and opens and closes an empty VM descriptor. If unavailable,
request supported nested virtualization and the appropriate non-root device
permissions from the provider or administrator. Do not bypass platform or
kernel security policies. `make preflight` enforces the same prerequisite
without the optional metadata file.

## 4. Build and load the kernel module

```sh
make
sudo insmod ./kernel_decision_gates.ko
```

Kbuild uses the running kernel's headers by default. Override with
`make KDIR=/path/to/headers` if appropriate. Only load a module built for
the running kernel. Where module signing is required, use the distribution's
supported signing and enrollment procedure.

The device is created with mode 0600. On a dedicated single-user deployment,
assign the device to the intended ordinary application user:

```sh
sudo chown "$(id -un)" /dev/kernel_decision_gates
sudo chmod 0600 /dev/kernel_decision_gates
python3 kernel_client.py info
```

The `info` operation reports the ABI, operation count and CPL read from the
x86 CS register in kernel context. The client refuses unexpected CPL or ABI
values; it has no user-space decision fallback.

## 5. Connect DeepSeek

The bridge uses the Python standard library. The default model identifier is
`deepseek-v4-pro`; override `DEEPSEEK_MODEL` with a supported model identifier
as needed. Run as the intended non-root application user.

```sh
read -rsp 'DeepSeek API key: ' DEEPSEEK_API_KEY; echo
export DEEPSEEK_API_KEY
python3 deepseek_bridge.py --flags 0x001 --attempts 0 \
  --expected 0x003 --observed 0x001 \
  'Explain the current research-cycle decision.'
unset DEEPSEEK_API_KEY
```

The flags and counters are supplied by the caller. The kernel evaluates the
research-cycle operation and returns the raw words, CPL and decoded phase.
The bridge sends the question and receipt to DeepSeek over HTTPS; the model
returns advisory text. `--kernel-only` performs a local decision without a
network request. An unavailable KVM device, invalid research state or kernel
error prevents the API call. No API key is required for local evaluation.

All twelve operations are available through `kernel_client.py`; use
`python3 kernel_client.py --help` for the operation names. The standalone
client is a direct local ioctl interface. The API bridge additionally
requires KVM availability.

## 6. Source layout

| File | Purpose |
|---|---|
| `decision_gates.h` | 12 scalar decision functions, constants, optional assembly interface |
| `gate_uapi.h` | Fixed 64-byte ioctl ABI |
| `kernel_decision_gates.c` | Kernel miscdevice, scalar dispatch, CPL observation |
| `Makefile` | Linux Kbuild and KVM prerequisite entry point |
| `kernel_client.py` | Direct ioctl client |
| `kvm_preflight.py` | Mandatory KVM capability check and local server metadata |
| `deepseek_bridge.py` | Kernel decision receipt and remote AI API |
| `server.example.json` | Editable server configuration |

The C algorithms and numerical operation identifiers are preserved from the
provided decision header; identifiers use generic technical terminology.
The module uses the C implementations; optional assembly declarations are
retained without assembly bodies. These stateless gates evaluate supplied
facts; they do not independently authenticate facts or enforce application
side effects. If an effort decision contains both compute and stop bits, the
raw value is preserved. Neither action is automatically executed.

## 7. Unload

```sh
sudo rmmod kernel_decision_gates
make clean
```

## References

- Linux KVM API: https://docs.kernel.org/virt/kvm/api.html
- External modules: https://docs.kernel.org/kbuild/modules.html
- Miscellaneous devices: https://docs.kernel.org/driver-api/misc_devices.html
- DeepSeek API: https://api-docs.deepseek.com/api/create-chat-completion/
