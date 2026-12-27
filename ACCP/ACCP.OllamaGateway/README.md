# ACCP Ollama Gateway (free demo bridge)

This small .NET 10 gateway lets the hosted ACCP application call the existing `qwen3.5:4b-q4_K_M` Ollama model on a Windows development PC. It listens only on `127.0.0.1:11435`, forwards only validated `POST /api/chat` requests to Ollama at `127.0.0.1:11434`, requires `think: false` so reasoning is not requested, requires a strong bearer secret, limits body size/output tokens/request rate, permits one active inference at a time, and does not log prompts or completions. Never expose Ollama port 11434 directly.

## Important limitations

This is a zero-cost graduation/demo arrangement, not a 24/7 hosted inference service. The PC, Ollama, gateway, and Cloudflare Tunnel must all remain running. A Cloudflare Quick Tunnel gives a temporary hostname that can change after restart and has no uptime guarantee. When the PC sleeps, loses internet, or the tunnel stops, the hosted chatbot cannot reach the model. The public ASP.NET application has no automatic AI fallback in production.

## Start the local gateway on Windows PowerShell

1. Pull the repository update and confirm the model is available:

   ```powershell
   git pull --ff-only origin main
   ollama list
   ```

2. Create a strong token once, store it in the current Windows user environment, and load it into this PowerShell process. Do not put the value in the repository, source code, screenshots, or chat messages.

   ```powershell
   $token = [Environment]::GetEnvironmentVariable('ACCP_OLLAMA_GATEWAY_TOKEN', 'User')
   if ([string]::IsNullOrWhiteSpace($token)) {
       $bytes = New-Object byte[] 32
       $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
       try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
       $token = [Convert]::ToBase64String($bytes)
       [Environment]::SetEnvironmentVariable('ACCP_OLLAMA_GATEWAY_TOKEN', $token, 'User')
   }
   $env:ACCP_OLLAMA_GATEWAY_TOKEN = $token
   $env:ACCP_OLLAMA_MODEL = 'qwen3.5:4b-q4_K_M'
   ```

3. In this PowerShell window, start the gateway. It binds only to loopback:

   ```powershell
   dotnet run --project '.\ACCP\ACCP.OllamaGateway\ACCP.OllamaGateway.csproj' --configuration Release
   ```

4. In a second PowerShell window, start the temporary tunnel to the gateway only (install `cloudflared` first if needed):

   ```powershell
   cloudflared tunnel --url http://127.0.0.1:11435
   ```

   Keep both windows open. Copy the generated `https://....trycloudflare.com` hostname. Do not publish it in a public post. The bearer token is still required by the gateway.

## Configure MonsterASP securely

In the website's control panel, add these **environment variables** (not checked-in `appsettings.json`):

| Variable | Value |
| --- | --- |
| `AI__Ollama__Enabled` | `true` |
| `AI__Ollama__Endpoint` | `https://<the-current-Quick-Tunnel-host>/` |
| `AI__Ollama__ApiKey` | The same locally stored `ACCP_OLLAMA_GATEWAY_TOKEN` value |
| `AI__Ollama__Model` | `qwen3.5:4b-q4_K_M` |
| `AI__Ollama__TimeoutSeconds` | `10` |

Set the token directly in the hosting control panel; never send it to the client/browser or commit it. Restart the website after changing settings. When the Quick Tunnel hostname changes, update `AI__Ollama__Endpoint` and restart the site again. Re-publish the ASP.NET website build from `ACCP/ACCP.Web/ACCP.Web.csproj` so the latest application code is on MonsterASP; a GitHub push alone does not deploy unless a deployment action has separately been configured.

The application accepts a remote endpoint only when it uses HTTPS on the default port and its host is under `trycloudflare.com`; arbitrary remote hosts are rejected before the bearer token is sent.

## Check the bridge

From the Windows PC, this non-secret health check should return `status: ready` while the gateway is running:

```powershell
Invoke-RestMethod 'http://127.0.0.1:11435/healthz'
```

The health endpoint does not prove that Ollama can answer a generation request; test the chatbot from the hosted site while all four components (website, PC, Ollama, and tunnel) are online. Never paste the gateway token into diagnostic logs or support messages.

## Local ONNX sensitive-media classifier on MonsterASP

Image uploads in `/cases/new` are screened locally in-process before saving, previewing, or sending to the multimodal vision model using `Falconsai/nsfw_image_detection` (`model_quantized.onnx`, ~83 MB, Apache-2.0) via `Microsoft.ML.OnnxRuntime` (MIT) and `SkiaSharp` (MIT). Never commit `.onnx` weights to Git and never send images to an external moderation API.

- **Default hosted search order:**
  1. `AI__SensitiveMedia__ModelPath` (maps to `AI:SensitiveMedia:ModelPath`; relative paths resolve from the app's content root)
  2. `ACCP_SENSITIVE_MEDIA_ONNX_MODEL_PATH`
  3. `<ContentRoot>/App_Data/Models/falconsai-nsfw-onnx/model_quantized.onnx` (outside `wwwroot`, not publicly downloadable)
  4. `<UserProfile>/accp-local-models/falconsai-nsfw-onnx/model_quantized.onnx` (local developer PC)
- **Memory & plan caveat on MonsterASP:** Loading the ONNX ViT-Base session adds ~118 MB RAM on top of ASP.NET Core, Blazor Server, and EF Core. On the MonsterASP **Free plan (256 MB RAM cap)**, this exceeds or approaches the worker-process recycling threshold; a **512 MB+ RAM plan** (with Workstation GC if needed) and real post-deploy verification on the actual host are required before enabling hosted image screening.
- **Fail-closed behavior if the ONNX file is missing or cannot load:** All image uploads are safely refused (no storage, no thumbnail, no Gateway/LLM call), the UI clearly informs the reporter that image analysis is unavailable, and **text-only intake chat continues normally**.
- **Scope limitation:** The classifier estimates sexual/nudity probability only. It does **not** verify whether an image is AI-generated/deepfaked/authentic and does **not** determine the age or identity of any person.
