# Primo crypto API

This NestJS service encrypts and decrypts string payloads with AES-256-GCM and RSA. It exposes `POST /get-encrypt-data`, `POST /get-decrypt-data`, and interactive Swagger documentation at `/api-docs`.

## Prerequisites

Install Node.js 20 or newer and npm. Then install project dependencies:

```bash
npm install
```

## Configure RSA keys

The service validates that the RSA private key and RSA public key match on startup. Configure the key pair with one of the three options below.

### Generate a local key pair

Run the key generator script to write a fresh RSA-2048 key pair into `.env`:

```bash
npm run keys:generate
```

If `.env` already exists, pass `-- --force` to overwrite it:

```bash
npm run keys:generate -- --force
```

### Paste inline PEM values from cryptotools.net

1. Generate an RSA key pair at [cryptotools.net/rsagen](https://cryptotools.net/rsagen).
2. Copy `.env.example` to `.env`.
3. Replace the newlines inside each PEM block with `\n` and assign the values to `RSA_PRIVATE_KEY` and `RSA_PUBLIC_KEY`:

```env
PORT=3000
RSA_PRIVATE_KEY="-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----"
RSA_PUBLIC_KEY="-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
```

### Point to PEM files on disk

Save the private key and public key from [cryptotools.net/rsagen](https://cryptotools.net/rsagen) as PEM files, then set their paths in `.env`:

```env
PORT=3000
RSA_PRIVATE_KEY_PATH=./keys/private.pem
RSA_PUBLIC_KEY_PATH=./keys/public.pem
```

If you set both inline keys and file paths, the inline keys take precedence.

## Start the service

Run the service in watch mode during development:

```bash
npm run start:dev
```

Run a single non-watching instance:

```bash
npm run start
```

Build and run the compiled output for production:

```bash
npm run build
npm run start:prod
```

By default, the server listens on port `3000`. Set `PORT` in `.env` to listen on another port.

## Open Swagger documentation

Start the service, then open [http://localhost:3000/api-docs](http://localhost:3000/api-docs) in a browser. The raw OpenAPI JSON document is available at [http://localhost:3000/api-docs-json](http://localhost:3000/api-docs-json).

## API examples

### Encrypt a payload

`POST /get-encrypt-data` accepts a JSON body with a required `payload` string between 0 and 2000 characters.

```bash
curl -s -X POST http://localhost:3000/get-encrypt-data \
	-H "Content-Type: application/json" \
	-d '{"payload":"Hello Primo"}'
```

Response:

```json
{
	"successful": true,
	"error_code": "",
	"data": {
		"data1": "<base64 RSA-encrypted AES key + IV>",
		"data2": "<base64 AES-256-GCM auth tag + ciphertext>"
	}
}
```

`data1` contains the RSA-encrypted Base64 representation of the 32-byte AES key followed by the 12-byte IV. `data2` contains the Base64-encoded 16-byte authentication tag followed by the ciphertext.

### Decrypt a payload

`POST /get-decrypt-data` accepts the `data1` and `data2` strings returned by `POST /get-encrypt-data`. Responses using the previous format (AES key in `data1`, IV in `data2`) can also be decrypted.

```bash
curl -s -X POST http://localhost:3000/get-decrypt-data \
	-H "Content-Type: application/json" \
	-d '{"data1":"<data1>","data2":"<data2>"}'
```

Response:

```json
{
	"successful": true,
	"error_code": "",
	"data": {
		"payload": "Hello Primo"
	}
}
```

### Error responses

Validation failures and invalid ciphertext return HTTP `400` with `successful` set to `false`, `data` set to `null`, and an `error_code` value:

```json
{
	"successful": false,
	"error_code": "VALIDATION_ERROR",
	"data": null
}
```

| Error code | Meaning |
| --- | --- |
| `VALIDATION_ERROR` | Request fields failed DTO validation. |
| `INVALID_DATA1` | `data1` is not valid base64 or failed RSA decryption into valid AES key material (and IV for the current format). |
| `INVALID_DATA2` | `data2` is not valid base64 or is shorter than the 16-byte authentication tag (28 bytes for the previous format). |
| `DECRYPTION_FAILED` | AES-256-GCM authentication or decryption failed for `data2`. |
| `ENCRYPTION_FAILED` | The server failed to encrypt the payload. |
| `INTERNAL_ERROR` | An unhandled server error occurred. |

## Run tests

Run typechecking:

```bash
npm run typecheck
```

Run unit tests:

```bash
npm test
```

Run end-to-end tests:

```bash
npm run test:e2e
```
