const socket = io("http://127.0.0.1:5000");

let currentUser = "";
let selectedUser = "";
let selectedUserPublicKey = "";
let mySecretKey = "";

// Cache for shared secrets so we don't have to re-encapsulate on every message
// Format: target_username -> { secret_hex, cipher_hex }
let sharedSecrets = {};

function saveSecrets() {
    // We only keep secrets in RAM to prevent stale cache conflicts after server reboots
}

// UI Helper
function showStatus(msg, type="error") {
    const el = document.getElementById("auth-status");
    el.innerText = msg;
    el.style.color = type === "error" ? "var(--danger)" : "var(--success)";
}

// REGISTER
function registerUser() {
    const user = document.getElementById("username").value;
    const pass = document.getElementById("password").value;

    if (!user || !pass) {
        showStatus("Please enter username and password.");
        return;
    }

    showStatus("Generating Kyber512 Keys...", "success");
    socket.emit("register", { username: user, password: pass });
}

socket.on("register_response", (res) => {
    if (res.status === "success") {
        mySecretKey = res.secret_key;
        const user = document.getElementById("username").value;
        localStorage.setItem(`kyber_secret_key_${user}`, mySecretKey);
        showStatus("Registration Complete! Secret key stored securely.", "success");
        setTimeout(loginUser, 1000); // Auto login
    } else {
        showStatus("Registration failed. Username may exist.");
    }
});


// LOGIN
function loginUser() {
    const user = document.getElementById("username").value;
    const pass = document.getElementById("password").value;

    if (!user || !pass) {
        showStatus("Please enter username and password.");
        return;
    }

    const storedKey = localStorage.getItem(`kyber_secret_key_${user}`);
    if (!storedKey) {
        showStatus("No Quantum Secret Key found in local storage for decapsulation. Proceeding anyway...", "error");
    }

    socket.emit("login", { username: user, password: pass });
}

socket.on("login_response", (res) => {
    if (res.status === "success") {
        currentUser = res.username;
        document.getElementById("current-user-display").innerText = currentUser;
        
        if (res.secret_key) {
            mySecretKey = res.secret_key;
            localStorage.setItem(`kyber_secret_key_${currentUser}`, mySecretKey);
        } else {
            mySecretKey = localStorage.getItem(`kyber_secret_key_${currentUser}`) || "";
        }
        
        // Reset shared secrets for the new session
        sharedSecrets = {};
        
        // Switch Views
        document.getElementById("auth-view").classList.remove("active-view");
        document.getElementById("chat-view").classList.add("active-view");
    } else {
        showStatus("Login failed. Check credentials.");
    }
});


// LOAD CONTACTS
socket.on("contacts", (contacts) => {
    const box = document.getElementById("contacts");
    box.innerHTML = "";

    contacts.forEach(userObj => {
        // userObj is now a dict {username, last_seen}
        const username = typeof userObj === "object" ? userObj.username : userObj;
        const div = document.createElement("div");
        div.className = "contact-item";
        div.innerHTML = `
            <div class="avatar">${username.charAt(0).toUpperCase()}</div>
            <div>${username}</div>
        `;
        div.onclick = () => openChat(username, div);
        box.appendChild(div);
    });
});

// OPEN CHAT
function openChat(user, element) {
    selectedUser = user;
    
    // UI Update
    document.querySelectorAll(".contact-item").forEach(el => el.classList.remove("active"));
    if (element) element.classList.add("active");
    
    document.getElementById("chat-header-name").innerText = "Channel: " + user;
    document.getElementById("chat-box").innerHTML = "";
    document.getElementById("e2ee-badge").classList.remove("hidden");

    // Clear previous keys and force new encapsulation on chat open
    selectedUserPublicKey = "";
    delete sharedSecrets[user];
    
    // Fetch target user's public key
    socket.emit("request_public_key", { target_username: user });

    // Request chat history
    socket.emit("load_chat", { sender: currentUser, receiver: user });
}

socket.on("public_key_response", (res) => {
    if (res.target === selectedUser) {
        selectedUserPublicKey = res.public_key;
        console.log(`Received public key for ${res.target}`);
    }
});


// SEND MESSAGE (THE MAGIC HAPPENS HERE)
async function sendMessage() {
    const input = document.getElementById("message-input");
    const plaintext = input.value;

    if (plaintext.trim() === "") return;
    if (!selectedUser || !selectedUserPublicKey) {
        alert("Wait for Quantum Handshake to complete...");
        return;
    }

    input.value = "Encrypting...";
    input.disabled = true;

    try {
        let activeSharedSecret = sharedSecrets[selectedUser] ? sharedSecrets[selectedUser].secret : null;
        let cTarget = sharedSecrets[selectedUser] ? sharedSecrets[selectedUser].cipher_target : null;
        let cSender = sharedSecrets[selectedUser] ? sharedSecrets[selectedUser].cipher_sender : null;

        // Step 1: Encapsulate if we don't have a shared secret yet
        if (!activeSharedSecret) {
            const encapRes = await fetch('/api/crypto/encapsulate', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ target_username: selectedUser, sender_username: currentUser })
            });
            const encapData = await encapRes.json();
            
            if (encapData.status !== "success") throw new Error("PQC Encapsulation failed");
            
            activeSharedSecret = encapData.shared_secret;
            cTarget = encapData.ciphertext_target;
            cSender = encapData.ciphertext_sender;
            
            // Cache it for this session to make follow up messages faster
            sharedSecrets[selectedUser] = { secret: activeSharedSecret, cipher_target: cTarget, cipher_sender: cSender };
            saveSecrets();
        }

        // Step 2: AES Encrypt the plaintext using the newly derived activeSharedSecret
        const aesRes = await fetch('/api/crypto/encrypt', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ 
                shared_secret: activeSharedSecret, 
                message: plaintext 
            })
        });
        const aesData = await aesRes.json();

        // Step 3: Emit encrypted payload
        socket.emit("message", {
            sender: currentUser,
            receiver: selectedUser,
            ciphertext: `${cTarget}:${cSender}`, // Dual Kyber ciphertexts
            payload: aesData.encrypted     // The AES locked message
        });

        // Add to our own screen instantly
        addMessageToUI(plaintext, "sent", new Date().toLocaleTimeString([], {hour: '2-digit', minute:'2-digit'}));

    } catch (err) {
        console.error("Encryption flow error:", err);
        alert("Failed to encrypt message securely.");
    } finally {
        input.value = "";
        input.disabled = false;
        input.focus();
    }
}


// RECEIVE MESSAGE
socket.on("message", async (msg) => {
    // Only process it if it belongs to the current active chat view
    if ((msg.sender === selectedUser && msg.receiver === currentUser) || 
        (msg.sender === currentUser && msg.receiver === selectedUser)) {
        
        // Skip messages we just sent (already UI updated)
        if (msg.sender === currentUser) return;

        await processAndDisplayEncryptedMessage(msg.packed_message, msg.time, "received", msg.sender, msg.is_read);
        
        // Let server know we read it
        if (msg.sender === selectedUser && msg.receiver === currentUser) {
            socket.emit("mark_read", { sender: selectedUser, receiver: currentUser });
        }
    } else if (msg.receiver === currentUser) {
        // Just a subtle notification if they are not selected
        console.log("New message from", msg.sender);
    }
});

// LOAD CHAT HISTORY
socket.on("chat_history", async (history) => {
    const chatBox = document.getElementById("chat-box");
    chatBox.innerHTML = ""; // Clear existing

    if (history.length === 0) {
        chatBox.innerHTML = '<div class="empty-state"><p>No messages in this quantum channel.</p></div>';
        return;
    }

    for (const msg of history) {
        let type = msg.sender === currentUser ? "sent" : "received";
        let pertinentUser = msg.sender === currentUser ? msg.receiver : msg.sender;
        await processAndDisplayEncryptedMessage(msg.packed_message, msg.time, type, pertinentUser, msg.is_read);
    }
});


// DECRYPTION PIPELINE
// Support passing is_read boolean from history/message
async function processAndDisplayEncryptedMessage(packedPayload, time, uiType, pertinentUser, isRead=false) {
    if (!mySecretKey && uiType === "received") {
        addMessageToUI("[Decryption Failed: No Secret Key]", uiType, time, isRead);
        return;
    }

    try {
        const payloadParts = packedPayload.split("|");
        if (payloadParts.length !== 2) throw new Error("Invalid payload format");
        
        const ciphertexts = payloadParts[0];
        const aesPayload = payloadParts[1];

        // Parse Dual Ciphertexts (Receiver : Sender)
        let targetCipher, senderCipher;
        if (ciphertexts.includes(":")) {
            [targetCipher, senderCipher] = ciphertexts.split(":");
        } else {
            // Backwards compatibility for old format in cache
            targetCipher = ciphertexts;
            senderCipher = ciphertexts;
        }

        let activeSharedSecret;

        // Sent messages: Decapsulate our own senderCipher
        if (uiType === "sent") {
            if (sharedSecrets[pertinentUser] && sharedSecrets[pertinentUser].cipher_sender === senderCipher) {
                activeSharedSecret = sharedSecrets[pertinentUser].secret;
            } else {
                const decapRes = await fetch('/api/crypto/decapsulate', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ ciphertext: senderCipher, secret_key: mySecretKey })
                });
                const decapData = await decapRes.json();
                if (decapData.status !== "success") throw new Error("Decapsulation failed");
                activeSharedSecret = decapData.shared_secret;
                
                sharedSecrets[pertinentUser] = { secret: activeSharedSecret, cipher_target: targetCipher, cipher_sender: senderCipher };
                saveSecrets();
            }
        } 
        // Received messages: Decapsulate the targetCipher
        else if (uiType === "received") {
            if (sharedSecrets[pertinentUser] && sharedSecrets[pertinentUser].cipher_target === targetCipher) {
                activeSharedSecret = sharedSecrets[pertinentUser].secret;
            } else {
                const decapRes = await fetch('/api/crypto/decapsulate', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ ciphertext: targetCipher, secret_key: mySecretKey })
                });
                const decapData = await decapRes.json();
                if (decapData.status !== "success") throw new Error("Decapsulation failed");
                activeSharedSecret = decapData.shared_secret;
                
                sharedSecrets[pertinentUser] = { secret: activeSharedSecret, cipher_target: senderCipher, cipher_sender: targetCipher };
                saveSecrets();
            }
        }

        // AES Decrypt
        const decRes = await fetch('/api/crypto/decrypt', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ 
                shared_secret: activeSharedSecret, 
                encrypted_message: aesPayload 
            })
        });
        const decData = await decRes.json();
        
        if (decData.status === "success") {
            addMessageToUI(decData.decrypted, uiType, time, isRead, packedPayload);
        } else {
            addMessageToUI("[Corrupted Payload]", uiType, time, isRead);
        }

    } catch (err) {
        console.error(err);
        addMessageToUI(`[Encrypted BLOB: ${packedPayload.substring(0, 20)}...]`, uiType, time, isRead);
    }
}


// READ RECEIPTS & STATUS
socket.on("read_receipt", (data) => {
    // If we are viewing the person who just read our messages
    if (data.viewer === selectedUser) {
        // Change all grey ticks to neon blue
        document.querySelectorAll('.read-receipt:not(.read)').forEach(el => {
            el.classList.add('read');
        });
    }
});

socket.on("status_update", (data) => {
    socket.emit("request_contacts", {username: currentUser});

    if (data.username === selectedUser) {
        const subtitle = document.getElementById("chat-target-status");
        if (subtitle) {
            subtitle.innerText = data.status;
            subtitle.classList.remove("hidden");
            if (data.status === "Online") {
                subtitle.classList.add("online");
            } else {
                subtitle.classList.remove("online");
            }
        }
    }
});

// UI LOGIC
function addMessageToUI(text, type, time, isRead=false, rawCiphertext=null) {
    const chat = document.getElementById("chat-box");
    
    // Remove empty state if still there
    const emptyState = chat.querySelector('.empty-state');
    if (emptyState) emptyState.remove();

    const wrapper = document.createElement("div");
    wrapper.className = `msg-wrapper msg-${type}`;

    const bubble = document.createElement("div");
    bubble.className = "msg-bubble";

    const textSpan = document.createElement("span");
    textSpan.className = "msg-text";

    // Build Footer with Time and SVG Ticks
    const footer = document.createElement("div");
    footer.className = "msg-footer";
    
    const timeSpan = document.createElement("span");
    timeSpan.className = "msg-meta";
    timeSpan.innerText = time;
    footer.appendChild(timeSpan);
    
    // Add blue tick logic for sent messages
    if (type === "sent") {
        const receiptSpan = document.createElement("span");
        receiptSpan.className = "read-receipt" + (isRead ? " read" : "");
        // WhatsApp style double check SVG
        receiptSpan.innerHTML = `<svg viewBox="0 0 24 24"><path d="M4 12l4 4 8-8M10 16l4 4 8-8"></path></svg>`;
        footer.appendChild(receiptSpan);
    }

    if (rawCiphertext) {
        textSpan.innerText = `[🔒 PQC Locked] ${rawCiphertext.substring(0, 18)}...`;
        textSpan.style.fontFamily = "monospace";
        textSpan.style.color = "var(--success)";
        textSpan.style.opacity = "0.8";
        textSpan.style.transition = "all 0.3s ease";
        
        bubble.appendChild(textSpan);
        bubble.appendChild(footer);
        wrapper.appendChild(bubble);
        chat.appendChild(wrapper);
        chat.scrollTop = chat.scrollHeight;

        setTimeout(() => {
            textSpan.style.opacity = "0";
            setTimeout(() => {
                textSpan.innerText = text;
                textSpan.style.fontFamily = "inherit";
                textSpan.style.color = "";
                textSpan.style.opacity = "1";
            }, 300);
        }, 4700); // Reveal after 5 seconds
    } else {
        textSpan.innerText = text;
        bubble.appendChild(textSpan);
        bubble.appendChild(footer);
        wrapper.appendChild(bubble);
        chat.appendChild(wrapper);
    }

    chat.scrollTop = chat.scrollHeight;
}

function handleKeyPress(e) {
    if (e.key === 'Enter') {
        sendMessage();
    }
}

function addEmoji(emoji) {
    const input = document.getElementById("message-input");
    input.value += emoji;
    input.focus();
}
