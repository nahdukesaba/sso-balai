# API Documentation: Tambah Pegawai & Akun SSO dari Admin Aplikasi

Dokumen ini ditujukan untuk developer / AI Coding Assistant pada website aplikasi internal **BP3KP Sumatera II** agar admin aplikasi (yang memiliki role `admin` di aplikasi tersebut, **meskipun bukan Superadmin SSO**) dapat menambahkan pegawai sekaligus membuatkan akun SSO tanpa membuka web Admin Pusat SSO.

---

## 1. Ringkasan Endpoint

- **Method & URL**: `POST https://sso.bp3kpsumatera2.com/api/v1/auth/sso/pegawai`
- **Autentikasi**: `Authorization: Bearer <accessToken>`
  - Gunakan `accessToken` milik user yang sedang login (diperoleh dari `POST /api/v1/auth/sso/exchange`).
  - Backend SSO memverifikasi bahwa pemanggil memiliki role **`admin`** (`status = approved`) pada aplikasi target (atau merupakan Superadmin SSO).
  - Admin hanya dapat menambahkan pegawai sebagai role `user` pada aplikasi tersebut.
- **Password Default**:
  - Tidak perlu mengirim field password.
  - User baru otomatis dibuat dengan password default **`balaisumut`**.
  - Jika `email` sudah terdaftar di SSO, password lama **tidak ditimpa**; field profil pegawai yang masih kosong akan diisi (*backfill*), dan user otomatis di-approve aksesnya ke aplikasi pemanggil.

---

## 2. Request Headers

```http
Content-Type: application/json
Authorization: Bearer <accessToken>
```

---

## 3. Request Body (JSON)

Mendukung format `camelCase` maupun `snake_case`.

| Field | Alias | Wajib | Keterangan |
| :--- | :--- | :---: | :--- |
| `clientId` | `client_id`, `appCode`, `app_code`, atau header `X-SSO-Client-Id` | **Ya** | Client ID / Code aplikasi pemanggil (contoh: `arsiparis-web`) |
| `email` | - | **Ya** | Email pegawai (harus valid) |
| `fullName` | `full_name`, `nama` | **Ya** | Nama lengkap pegawai |
| `nip` | - | Opsional* | NIP pegawai (18 digit) |
| `jabatan` | - | Opsional* | Nama jabatan (diformat Title Case otomatis oleh SSO) |
| `nik` | - | Opsional | NIK (untuk Non-ASN jika tidak punya NIP) |
| `golongan` | - | Opsional | Contoh: `Penata Muda - III/a`, `PPPK Golongan IX` |
| `phone` | `no_hp` | Opsional | Nomor HP / WhatsApp |
| `gelarDepan` | `gelar_depan` | Opsional | Contoh: `Dr.`, `Ir.` |
| `gelarBelakang` | `gelar_belakang` | Opsional | Contoh: `S.T., M.T.` |
| `alamat` | - | Opsional | Alamat domisili |

> **Catatan**: Form di aplikasi klien cukup menyediakan **Nama Lengkap, Email, NIP, dan Jabatan** (plus field lain sebagai opsional jika diperlukan). Jika `golongan` atau `nip`/`nik` belum diisi saat dibuat, `profileComplete` bernilai `false` sehingga pegawai akan diminta melengkapinya saat login pertama kali di `/lengkapi-data`.

### Contoh Request Minimal

```json
{
  "clientId": "arsiparis-web",
  "email": "budi.santoso@bp3kpsumatera2.com",
  "fullName": "Budi Santoso",
  "nip": "199001012019031001",
  "jabatan": "Pranata Komputer Ahli Pertama"
}
```

---

## 4. Response

### `201 Created` (User & Pegawai Baru Dibuat)

```json
{
  "ok": true,
  "created": true,
  "defaultPassword": "balaisumut",
  "profileComplete": false,
  "user": {
    "id": "uuid-app-user",
    "email": "budi.santoso@bp3kpsumatera2.com",
    "fullName": "Budi Santoso"
  },
  "pegawai": {
    "id": "uuid-pegawai",
    "fullName": "Budi Santoso",
    "nip": "199001012019031001",
    "nik": "",
    "jabatan": "Pranata Komputer Ahli Pertama",
    "golongan": "",
    "phone": "",
    "gelarDepan": "",
    "gelarBelakang": "",
    "alamat": ""
  },
  "membership": {
    "applicationId": "uuid-app",
    "applicationCode": "arsiparis",
    "clientId": "arsiparis-web",
    "role": "user",
    "status": "approved"
  }
}
```

### `200 OK` (Email Sudah Ada di SSO — Backfill & Approve Akses)

Struktur sama dengan di atas, dengan `"created": false` dan tanpa field `"defaultPassword"`.

### Error Responses

| HTTP Status | `error` | Penyebab |
| :--- | :--- | :--- |
| `400` | `invalid_request` / `missing_client_id` / `invalid_email` / `missing_full_name` | JSON rusak atau field wajib kosong/tidak valid |
| `401` | `missing_token` / `invalid_token` / `unauthorized` | Header Bearer token tidak ada, tidak valid, atau kedaluwarsa |
| `403` | `forbidden` | User login bukan `admin` di aplikasi target |
| `404` | `application_not_found` | `clientId` / `appCode` tidak terdaftar atau nonaktif |
| `409` | `pegawai_conflict` | `nip` atau `nik` sudah dipakai pegawai lain di SSO |

---

## 5. Contoh Implementasi (TypeScript / Fetch)

```ts
export async function tambahPegawaiKeSSO(
  adminAccessToken: string,
  payload: {
    email: string;
    fullName: string;
    nip?: string;
    jabatan?: string;
    nik?: string;
    golongan?: string;
    phone?: string;
    gelarDepan?: string;
    gelarBelakang?: string;
    alamat?: string;
  }
) {
  const res = await fetch("https://sso.bp3kpsumatera2.com/api/v1/auth/sso/pegawai", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${adminAccessToken}`,
    },
    body: JSON.stringify({
      clientId: process.env.SSO_CLIENT_ID!, // mis. "arsiparis-web"
      ...payload,
    }),
  });

  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.message || "Gagal menambahkan pegawai ke SSO");
  }
  return data;
}
```
