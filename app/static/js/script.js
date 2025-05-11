document.addEventListener('DOMContentLoaded', function() {
    const form = document.getElementById('upload-form');
    const resultsSection = document.getElementById('results');
    const vulnerabilitiesList = document.getElementById('vulnerabilities-list');
    const fixedCode = document.getElementById('fixed-code');

    form.addEventListener('submit', async function(e) {
        e.preventDefault();
        
        const formData = new FormData(form);
        
        try {
            const response = await fetch(form.action, {
                method: 'POST',
                body: formData
            });
            
            const data = await response.json();
            
            if (response.ok) {
                // Display results
                displayResults(data);
            } else {
                alert('Error: ' + (data.error || 'An error occurred during analysis'));
            }
        } catch (error) {
            console.error('Error:', error);
            alert('An error occurred while processing your request');
        }
    });

    function displayResults(data) {
        // Show vulnerabilities
        if (data.vulnerabilities && data.vulnerabilities.length > 0) {
            vulnerabilitiesList.innerHTML = data.vulnerabilities.map(vuln => `
                <div class="vulnerability">
                    <h4>${vuln.title}</h4>
                    <p>${vuln.description}</p>
                    <p>Severity: ${vuln.severity}</p>
                </div>
            `).join('');
        } else {
            vulnerabilitiesList.innerHTML = '<p>No vulnerabilities found.</p>';
        }

        // Show fixed code if available
        if (data.fixed_code) {
            fixedCode.textContent = data.fixed_code;
        }

        // Show results section
        resultsSection.style.display = 'block';
    }
}); 