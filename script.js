// Select DOM elements
const fileInput = document.getElementById('fileInput');
const passwordInput = document.getElementById('passwordInput');
const togglePasswordBtn = document.getElementById('togglePassword');
const encryptBtn = document.getElementById('encryptBtn');
const decryptBtn = document.getElementById('decryptBtn');
const statusDiv = document.getElementById('status');

// Variables
let selectedFile = null;

// --- Event Listeners ---

// File section listener
fileInput.addEventListener('change', (event) => {
    selectedFile = event.target.files[0];
    if (selectedFile) {
        updateStatus(`Selected file: ${selectedFile.name}`, 'normal');
    } else {
        updateStatus('No file selected.', 'normal');
    }
});

// Show/Hide Password listener
togglePasswordBtn.addEventListener('click', () => {
    if (passwordInput.type === 'password') {
        passwordInput.type = 'text';
        togglePasswordBtn.textContent = 'Hide';
    } else {
        passwordInput.type = 'password';
        togglePasswordBtn.textContent = 'Show';
    }
});

// Encrypt Button listener
encryptBtn.addEventListener('click', async () => {
    if (!validateInputs()) return;

    try {
        updateStatus('Encrypting file... Please wait.', 'process');
        
        const fileData = await readFile(selectedFile);
        const password = passwordInput.value;

        // 1. Generate a random salt
        const salt = window.crypto.getRandomValues(new Uint8Array(16));

        // 2. Derive a key from the password
        const key = await deriveKey(password, salt);

        // 3. Generate a random Initialization Vector (IV)
        const iv = window.crypto.getRandomValues(new Uint8Array(12));

        // 4. Encrypt the file content
        const encryptedContent = await window.crypto.subtle.encrypt(
            { name: "AES-GCM", iv: iv },
            key,
            fileData
        );

        // 5. Pack Salt + IV + Encrypted Data into a single blob
        // Structure: [Salt (16B)] [IV (12B)] [Encrypted Data]
        const blob = new Blob([salt, iv, encryptedContent], { type: 'application/octet-stream' });

        // 6. Trigger download
        downloadFile(blob, `${selectedFile.name}.encrypted`);
        updateStatus(`Success! Encrypted ${selectedFile.name}`, 'success');

    } catch (error) {
        console.error(error);
        updateStatus('Encryption failed. See console for details.', 'error');
    }
});

// Decrypt Button listener
decryptBtn.addEventListener('click', async () => {
    if (!validateInputs()) return;

    try {
        updateStatus('Decrypting file... Please wait.', 'process');

        const fileData = await readFile(selectedFile);
        const password = passwordInput.value;

        // The file should contain: [Salt (16B)] [IV (12B)] [Encrypted Data]
        // We need at least 16 + 12 = 28 bytes
        if (fileData.byteLength < 28) {
            throw new Error('File is too short to be a valid encrypted file.');
        }

        // 1. Extract Salt and IV
        const salt = fileData.slice(0, 16);
        const iv = fileData.slice(16, 28);
        const encryptedContent = fileData.slice(28);

        // 2. Derive the Key using the extracted Salt
        const key = await deriveKey(password, new Uint8Array(salt));

        // 3. Decrypt
        const decryptedContent = await window.crypto.subtle.decrypt(
            { name: "AES-GCM", iv: new Uint8Array(iv) },
            key,
            encryptedContent
        );

        // 4. Trigger download
        // Remove .encrypted extension if present, otherwise add -decrypted
        let originalName = selectedFile.name.replace('.encrypted', '');
        if (originalName === selectedFile.name) {
            originalName += '-decrypted';
        }
        
        const blob = new Blob([decryptedContent]);
        downloadFile(blob, originalName);
        updateStatus(`Success! Decrypted to ${originalName}`, 'success');

    } catch (error) {
        console.error(error);
        updateStatus('Decryption failed. Wrong password or corrupted file.', 'error');
    }
});

// --- Helper Functions ---

function validateInputs() {
    if (!selectedFile) {
        updateStatus('Please select a file first.', 'error');
        return false;
    }
    if (!passwordInput.value) {
        updateStatus('Please enter a password.', 'error');
        return false;
    }
    return true;
}

function updateStatus(message, type) {
    statusDiv.textContent = message;
    statusDiv.className = 'status-box'; // reset
    if (type === 'success') statusDiv.classList.add('status-success');
    if (type === 'error') statusDiv.classList.add('status-error');
    if (type === 'process') statusDiv.classList.add('status-process');
}

function readFile(file) {
    return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(reader.result);
        reader.onerror = () => reject(reader.error);
        reader.readAsArrayBuffer(file);
    });
}

function downloadFile(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

// --- Cryptography Helpers ---

async function deriveKey(password, salt) {
    const enc = new TextEncoder();
    const keyMaterial = await window.crypto.subtle.importKey(
        "raw",
        enc.encode(password),
        { name: "PBKDF2" },
        false,
        ["deriveKey"]
    );

    return window.crypto.subtle.deriveKey(
        {
            name: "PBKDF2",
            salt: salt,
            iterations: 100000,
            hash: "SHA-256"
        },
        keyMaterial,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
    );
}
