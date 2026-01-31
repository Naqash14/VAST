// Function to handle Registration
const sUp = document.getElementById('signup-form');
if(sUp) {
    sUp.onsubmit = async (e) => {
        e.preventDefault();
        const name = document.getElementById('signup-name').value;
        const email = document.getElementById('signup-email').value;
        const password = document.getElementById('signup-password').value;

        const res = await fetch('/api/signup', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ name, email, password })
        });
        const data = await res.json();
        
        if (res.ok) {
            alert("Registration Successful! Please login.");
            location.reload(); // Switch to login view
        } else {
            // This displays the "Password must be 8+ chars..." error on the screen
            alert("Signup Failed: " + data.message);
        }
    };
}
