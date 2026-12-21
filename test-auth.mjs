const baseUrl = 'http://localhost:4000';
const email = 'linhguman2011@gmail.com';

const sendRes = await fetch(`${baseUrl}/api/auth/send-otp`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ email }),
});
const sendData = await sendRes.json();
console.log('1. send-otp:', sendData);

const verifyRes = await fetch(`${baseUrl}/api/auth/verify-otp`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ email, otp: sendData.devOtp }),
});
console.log('2. verify-otp:', await verifyRes.json());

const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ email }),
});
const loginData = await loginRes.json();
console.log('3. login:', loginData.ok, loginData.email);

const meRes = await fetch(`${baseUrl}/api/auth/me`, {
  headers: { Authorization: `Bearer ${loginData.token}` },
});
console.log('4. me:', meRes.status, await meRes.json());