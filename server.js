const express = require('express');
const { spawn, exec } = require('child_process');
const fs = require('fs').promises;
const path = require('path');
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());
app.use(express.static('public'));

// Store active scans
const activeScans = new Map();

class ReconFramework {
    constructor(domain) {
        this.domain = domain;
        this.projectDir = path.join('./recon-results', domain);
        this.results = {
            domain: domain,
            timestamp: new Date().toISOString(),
            subdomains: [],
            technologies: {},
            urls: [],
            waybackUrls: [],
            nucleiFindings: [],
            fuzzing: [],
            status: 'running',
            progress: 0,
            currentStep: 'Initializing...'
        };
        this.currentStepIndex = 0;
        this.stopped = false;
        this.skipCurrent = false;
        this.currentProcess = null;
        this.activeProcesses = new Set();
    }
    async runStep(stepFunction, stepName, progress) {
        if (this.stopped) {
            console.log(`Scan stopped before step: ${stepName}`);
            return;
        }
        
        this.currentStepIndex++;
        this.updateProgress(stepName, progress);

        // Only skip entire step if it's not the fuzzing step
        if (this.skipCurrent && stepName !== 'Running directory fuzzing') {
            console.log(`Skipping step: ${stepName}`);
            this.skipCurrent = false;
            return;
        }

        try {
            await stepFunction.call(this);
        } catch (error) {
            if (this.stopped) {
                console.log(`Step ${stepName} was stopped`);
                return;
            }
            console.error(`Error in step ${stepName}:`, error);
        }
    }

  
    // Corrected skip() method - more granular control
    skip() {
        this.skipCurrent = true;
        this.killCurrentProcess();
        console.log('Skip requested - terminating current process');
        console.log(`Will skip current operation in step: ${this.results.currentStep}`);
    }

    stop() {
    this.stopped = true;
    this.results.status = 'stopped';
    this.killAllProcesses();
    
    // Save results when stopping so they can be retrieved
    this.saveResults().catch(error => {
        console.error('Error saving results on stop:', error);
    });
    
    console.log(`Recon stopped manually at step ${this.currentStepIndex}`);
}

    killCurrentProcess() {
    if (this.currentProcess && !this.currentProcess.killed) {
        try {
            const pid = this.currentProcess.pid;
            console.log(`Attempting to kill process PID: ${pid}`);
            
            // First try graceful termination
            process.kill(-pid, 'SIGTERM');
            
            // Set a timeout for forceful kill
            setTimeout(() => {
                if (this.currentProcess && !this.currentProcess.killed) {
                    try {
                        console.log(`Force killing process PID: ${pid}`);
                        process.kill(-pid, 'SIGKILL');
                    } catch (error) {
                        console.log(`Force kill failed: ${error.message}`);
                    }
                }
            }, 5000); // Wait 5 seconds before force kill
            
            console.log('Current process termination requested');
        } catch (error) {
            console.log('Error killing current process:', error.message);
            // Try individual process kill as fallback
            try {
                process.kill(this.currentProcess.pid, 'SIGKILL');
            } catch (e) {
                console.log('Fallback process kill failed - process might already be dead');
            }
        }
    }
}

    killAllProcesses() {
        this.activeProcesses.forEach(proc => {
            if (proc && !proc.killed) {
                try {
                    process.kill(-proc.pid, 'SIGTERM');
                } catch (error) {
                    try {
                        process.kill(-proc.pid, 'SIGKILL');
                    } catch (e) {
                        console.log('Process cleanup error:', e.message);
                    }
                }
            }
        });
        this.activeProcesses.clear();
        this.currentProcess = null;
    }

    async initialize() {
        if (this.stopped) return;
        
        try {
            await fs.mkdir(this.projectDir, { recursive: true });
            await fs.mkdir(path.join(this.projectDir, 'raw-output'), { recursive: true });
            console.log(`Initialized project directory: ${this.projectDir}`);
        } catch (error) {
            console.error('Error initializing project:', error);
        }
    }

    async saveResults() {
        try {
            const resultsFile = path.join(this.projectDir, 'results.json');
            await fs.writeFile(resultsFile, JSON.stringify(this.results, null, 2));
            console.log('Results saved to:', resultsFile);
        } catch (error) {
            console.error('Error saving results:', error);
        }
    }

    updateProgress(step, progress) {
        this.results.progress = progress;
        this.results.currentStep = step;
        console.log(`Progress: ${step} - ${progress}%`);
    }

    // Improved runCommand with better process management and skip handling
async runCommand(command, outputFile = null, timeoutSeconds = 300) {
    return new Promise((resolve, reject) => {
        if (this.stopped) {
            resolve({ code: -1, stdout: '', stderr: 'Stopped' });
            return;
        }

        console.log(`Running: ${command}`);
        
        const child = spawn('bash', ['-c', command], { 
            stdio: outputFile ? ['ignore', 'pipe', 'pipe'] : ['ignore', 'inherit', 'inherit'],
            detached: true
        });

        this.currentProcess = child;
        this.activeProcesses.add(child);

        let stdout = '';
        let stderr = '';
        let finished = false;
        let wasSkipped = false;

        // Set up timeout
        const timeout = setTimeout(() => {
            if (!finished) {
                console.log(`Command timed out after ${timeoutSeconds}s: ${command}`);
                this.killCurrentProcess();
            }
        }, timeoutSeconds * 1000);

        if (outputFile) {
            child.stdout.on('data', (data) => {
                if (this.stopped) return;
                stdout += data.toString();
            });
            
            child.stderr.on('data', (data) => {
                if (this.stopped) return;
                stderr += data.toString();
            });
        }

        // Check for stop/skip every 1 second (reduced from 2)
        const checkInterval = setInterval(() => {
            if (this.stopped) {
                clearInterval(checkInterval);
                clearTimeout(timeout);
                this.killCurrentProcess();
                return;
            }
            
            if (this.skipCurrent) {
                wasSkipped = true;
                clearInterval(checkInterval);
                clearTimeout(timeout);
                this.killCurrentProcess();
                return;
            }
        }, 1000);

        child.on('close', async (code) => {
            finished = true;
            clearInterval(checkInterval);
            clearTimeout(timeout);
            this.activeProcesses.delete(child);
            
            if (this.currentProcess === child) {
                this.currentProcess = null;
            }

            // Only save output if we have data and weren't stopped/skipped
            if (outputFile && stdout && !this.stopped && !wasSkipped) {
                try {
                    const outputPath = path.join(this.projectDir, 'raw-output', outputFile);
                    await fs.writeFile(outputPath, stdout);
                    console.log(`Raw output saved to: ${outputPath}`);
                } catch (error) {
                    console.error('Error writing raw output file:', error);
                }
            }
            
            // Return appropriate code based on termination reason
            const exitCode = wasSkipped ? -2 : (this.stopped ? -1 : code);
            resolve({ code: exitCode, stdout, stderr });
        });

        child.on('error', (error) => {
            finished = true;
            clearInterval(checkInterval);
            clearTimeout(timeout);
            this.activeProcesses.delete(child);
            
            if (this.currentProcess === child) {
                this.currentProcess = null;
            }
            
            console.error('Command error:', error);
            resolve({ code: -1, stdout: '', stderr: error.message });
        });
    });
}

    async findSubdomains() {
        if (this.stopped) return;
        this.updateProgress('Finding subdomains', 10);
        
        const subdomains = new Set();
        
        try {
            // Subfinder
            if (!this.stopped && !this.skipCurrent) {
                console.log('Running subfinder...');
                const subfinderCmd = `subfinder -d ${this.domain} -all -recursive -silent`;
                const subfinderResult = await this.runCommand(subfinderCmd, 'subfinder.txt', 120);
                
                if (subfinderResult.stdout && !this.stopped) {
                    subfinderResult.stdout.split('\n').forEach(sub => {
                        const cleaned = sub.trim();
                        if (cleaned && cleaned.includes('.')) {
                            subdomains.add(cleaned);
                        }
                    });
                }
            }

            // Assetfinder
            if (!this.stopped && !this.skipCurrent) {
                console.log('Running assetfinder...');
                const assetfinderCmd = `assetfinder --subs-only ${this.domain}`;
                const assetfinderResult = await this.runCommand(assetfinderCmd, 'assetfinder.txt', 120);
                
                if (assetfinderResult.stdout && !this.stopped) {
                    assetfinderResult.stdout.split('\n').forEach(sub => {
                        const cleaned = sub.trim();
                        if (cleaned && cleaned.includes('.')) {
                            subdomains.add(cleaned);
                        }
                    });
                }
            }

        } catch (error) {
            if (!this.stopped) {
                console.error('Error in subdomain enumeration:', error);
            }
        }

        if (!this.stopped) {
            this.results.subdomains = Array.from(subdomains);
            console.log(`Found ${this.results.subdomains.length} subdomains`);
            await this.saveResults();
            this.updateProgress('Subdomains found', 25);
        }
    }

    async detectTechnologies() {
    if (this.stopped) return;
    this.updateProgress('Detecting technologies', 30);
    
    try {
        const targetList = [this.domain, ...this.results.subdomains];
        const targetFile = path.join(this.projectDir, 'targets.txt');
        await fs.writeFile(targetFile, targetList.join('\n'));

        if (!this.stopped && !this.skipCurrent) {
            console.log('Running httpx for technology detection...');
            // Fixed: Use correct httpx command with proper flags
            const httpxCmd = `httpx-toolkit -l ${targetFile} \
-sc -td -title -cl -ip -cname -web-server \
-json -o httpx.json -rl 200 -timeout 5`;

            const httpxResult = await this.runCommand(httpxCmd, 'httpx.json', 180);

            if (httpxResult.stdout && !this.stopped) {
                const lines = httpxResult.stdout.trim().split('\n').filter(line => line.trim());
                
                lines.forEach(line => {
                    try {
                        const data = JSON.parse(line);
                        if (data.url) {
                            this.results.technologies[data.url] = {
                                title: data.title || '',
                                statusCode: data.status_code || data['status-code'] || 0,
                                contentLength: data.content_length || data['content-length'] || 0,
                                technologies: data.tech || data.technologies || [],
                                webServer: data.webserver || data['web-server'] || '',
                                ip: data.host || data.ip || '',
                                cname: data.cname || '',
                                cdn: data.cdn || ''
                            };
                        }
                    } catch (e) {
                        console.log('Failed to parse httpx line:', line.substring(0, 100));
                    }
                });
            }
        }

    } catch (error) {
        if (!this.stopped) {
            console.error('Error in technology detection:', error);
        }
    }

    if (!this.stopped) {
        console.log(`Found ${Object.keys(this.results.technologies).length} live hosts`);
        await this.saveResults();
        this.updateProgress('Technologies detected', 40);
    }
}

    // In server.js, replace the existing gatherUrls and waybackMachine methods with these:

// Replace the existing gatherUrls and waybackMachine methods with these fixed versions:

async gatherUrls() {
    if (this.stopped) return;
    this.updateProgress('Gathering URLs for each subdomain', 50);

    // Create live-hosts.txt like nuclei
    const liveHosts = Object.keys(this.results.technologies);
    const allTargets = liveHosts.length > 0 ? liveHosts : [this.domain];
    const liveHostsFile = path.join(this.projectDir, 'live-hosts.txt');
    await fs.writeFile(liveHostsFile, allTargets.join('\n'));

    // Initialize structure
    this.results.subdomainUrls = {};

    try {
        for (const target of allTargets) {
            if (this.stopped) break;
            await this.collectUrlsForTarget(target);
        }
    } catch (err) {
        console.error('Error gathering URLs:', err);
    }

    if (!this.stopped) {
        await this.saveResults();
        this.updateProgress('URLs gathered for all subdomains', 60);
    }
}


// Replace your existing collectUrlsForTarget method with this fixed version:

async collectUrlsForTarget(target) {
    if (this.stopped || this.skipCurrent) return;
    
    try {
        console.log(`Collecting URLs for ${target}...`);
        const urls = new Set();
        const safeTargetName = target.replace(/[^a-zA-Z0-9]/g, '_');

        // Method 1: GAU with proper command structure and file output
        if (!this.stopped && !this.skipCurrent) {
            try {
                console.log(`Running GAU for ${target}...`);
                
                // GAU command without timeout constraints
                const gauCmd = `gau "${target}" --blacklist png,jpg,jpeg,gif,svg,css,ico,woff,woff2,ttf,eot,pdf,zip,rar,exe,dmg --threads 3`;
                
                // Use proper file output to capture results
                const gauResult = await this.runCommand(gauCmd, `gau_${safeTargetName}.txt`, 300);

                if (gauResult.stdout && gauResult.stdout.trim() && !this.stopped) {
                    const gauUrls = gauResult.stdout.split('\n')
                        .map(url => url.trim())
                        .filter(url => {
                            if (!url || !url.startsWith('http')) return false;
                            
                            // More comprehensive filtering
                            const unwantedExtensions = [
                                '.png', '.jpg', '.jpeg', '.gif', '.svg', '.bmp', '.webp', '.ico',
                                '.css', '.js', '.woff', '.woff2', '.ttf', '.eot', '.otf',
                                '.pdf', '.zip', '.rar', '.7z', '.tar', '.gz', '.exe', '.dmg',
                                '.mp3', '.mp4', '.avi', '.mov', '.wmv', '.flv', '.swf'
                            ];
                            
                            const urlLower = url.toLowerCase();
                            return !unwantedExtensions.some(ext => urlLower.includes(ext));
                        })
                        .slice(0, 300); // Limit to prevent memory issues

                    gauUrls.forEach(url => urls.add(url));
                    console.log(`GAU found ${gauUrls.length} URLs for ${target}`);
                }
            } catch (error) {
                console.log(`GAU failed for ${target}:`, error.message);
            }
        }

        // Method 2: Try katana if still not enough URLs
        if (!this.stopped && !this.skipCurrent && urls.size < 20) {
            try {
                console.log(`Running Katana for ${target}...`);
                
                // Katana command without timeout constraints
                const katanaCmd = `katana -u "${target}" -d 2 -jc -kf all -ef png,jpg,jpeg,gif,svg,css,ico,woff,pdf,zip -silent -nc`;
                
                const katanaResult = await this.runCommand(katanaCmd, `katana_${safeTargetName}.txt`, 180);
                
                if (katanaResult.stdout && katanaResult.stdout.trim()) {
                    const katanaUrls = katanaResult.stdout.split('\n')
                        .map(url => url.trim())
                        .filter(url => url && url.startsWith('http'))
                        .slice(0, 100);
                        
                    katanaUrls.forEach(url => urls.add(url));
                    console.log(`Katana found ${katanaUrls.length} additional URLs for ${target}`);
                }
            } catch (error) {
                console.log(`Katana failed for ${target}:`, error.message);
            }
        }

        // Store URLs for this target and save to file
        if (!this.stopped) {
            const urlArray = Array.from(urls).slice(0, 500);
            this.results.subdomainUrls[target] = urlArray;
            
            // Save URLs to file for this subdomain
            if (urlArray.length > 0) {
                const urlsFile = path.join(this.projectDir, `urls_${safeTargetName}.txt`);
                await fs.writeFile(urlsFile, urlArray.join('\n'));
                console.log(`Saved ${urlArray.length} URLs for ${target} to urls_${safeTargetName}.txt`);
            }
        }

    } catch (error) {
        console.error(`Error collecting URLs for ${target}:`, error);
        this.results.subdomainUrls[target] = [];
    }
}

async waybackMachine() {
    if (this.stopped) return;
    this.updateProgress('Checking Wayback Machine for all subdomains', 65);

    // Create live-hosts.txt if not already there
    const liveHosts = Object.keys(this.results.technologies);
    const allTargets = liveHosts.length > 0 ? liveHosts : [this.domain];
    const liveHostsFile = path.join(this.projectDir, 'live-hosts.txt');
    await fs.writeFile(liveHostsFile, allTargets.join('\n'));

    // Initialize wayback URLs structure
    this.results.subdomainWaybackUrls = {};

    try {
        for (const target of allTargets) {
            if (this.stopped) break;
            await this.collectWaybackUrlsForTarget(target);
        }
    } catch (error) {
        console.error('Error with wayback machine:', error);
    }

    if (!this.stopped) {
        await this.saveResults();
        this.updateProgress('Wayback analysis complete for all subdomains', 70);
    }
}

async collectWaybackUrlsForTarget(target) {
    if (this.stopped || this.skipCurrent) return;
    
    try {
        console.log(`Collecting wayback URLs for ${target}...`);
        const waybackUrls = new Set();
        const safeTargetName = target.replace(/[^a-zA-Z0-9]/g, '_');

        // Single method: Direct Wayback Machine API call with curl
        if (!this.stopped && !this.skipCurrent) {
            try {
                // Add delay to avoid rate limiting
                await new Promise(resolve => setTimeout(resolve, 2000));
                
                console.log(`Querying Wayback Machine API for ${target}...`);
                
                const apiCmd = `curl -s "http://web.archive.org/cdx/search/cdx?url=*.${target}/*&output=text&fl=original&collapse=urlkey"`;
                
                const apiResult = await this.runCommand(apiCmd, `wayback_api_${safeTargetName}.txt`, 100);
                
                if (apiResult.stdout && apiResult.stdout.trim()) {
                    const apiUrls = apiResult.stdout.split('\n')
                        .map(url => url.trim())
                        .filter(url => {
                            if (!url || !url.startsWith('http')) return false;
                            
                            // Filter out unwanted file types
                            const unwanted = ['.png', '.jpg', '.jpeg', '.gif', '.svg', '.css', '.ico', 
                                            '.woff', '.woff2', '.ttf', '.eot', '.pdf', '.zip', '.rar', 
                                            '.exe', '.dmg', '.js', '.mp3', '.mp4', '.avi'];
                            
                            return !unwanted.some(ext => url.toLowerCase().includes(ext));
                        })
                        .slice(0, 500); // Increased limit since this is the only method

                    apiUrls.forEach(url => waybackUrls.add(url));
                    console.log(`Wayback Machine API found ${apiUrls.length} URLs for ${target}`);
                } else {
                    console.log(`No results from Wayback Machine API for ${target}`);
                }
            } catch (error) {
                console.log(`Wayback Machine API failed for ${target}:`, error.message);
            }
        }

        // Store wayback URLs for this target and save to file
        if (!this.stopped) {
            const waybackArray = Array.from(waybackUrls).slice(0, 500);
            this.results.subdomainWaybackUrls[target] = waybackArray;
            
            // Save wayback URLs to file for this subdomain
            if (waybackArray.length > 0) {
                const waybackFile = path.join(this.projectDir, `wayback_${safeTargetName}.txt`);
                await fs.writeFile(waybackFile, waybackArray.join('\n'));
                console.log(`Saved ${waybackArray.length} wayback URLs for ${target} to wayback_${safeTargetName}.txt`);
            } else {
                console.log(`No wayback URLs found for ${target}`);
            }
        }

    } catch (error) {
        console.error(`Error collecting wayback URLs for ${target}:`, error);
        this.results.subdomainWaybackUrls[target] = [];
    }
}

// Also add this debugging method to help troubleshoot:

async debugUrlCollection(target) {
    console.log(`=== DEBUG: URL Collection for ${target} ===`);
    
    // Test GAU availability
    try {
        const gauTest = await this.runCommand('which gau', null, 10);
        console.log(`GAU available: ${gauTest.code === 0 ? 'YES' : 'NO'}`);
        if (gauTest.stdout) console.log(`GAU path: ${gauTest.stdout.trim()}`);
    } catch (e) {
        console.log('GAU test failed:', e.message);
    }
    
    // Test waybackurls availability
    try {
        const waybackTest = await this.runCommand('which waybackurls', null, 10);
        console.log(`Waybackurls available: ${waybackTest.code === 0 ? 'YES' : 'NO'}`);
        if (waybackTest.stdout) console.log(`Waybackurls path: ${waybackTest.stdout.trim()}`);
    } catch (e) {
        console.log('Waybackurls test failed:', e.message);
    }
    
    // Test basic curl
    try {
        const curlTest = await this.runCommand('curl --version | head -1', null, 10);
        console.log(`Curl version: ${curlTest.stdout ? curlTest.stdout.trim() : 'Not available'}`);
    } catch (e) {
        console.log('Curl test failed:', e.message);
    }
    
    console.log('=== END DEBUG ===');
}


async runNuclei() {
    if (this.stopped) return;
    this.updateProgress('Running Nuclei scans', 75);
    
    try {
        const liveHosts = Object.keys(this.results.technologies);
        if (liveHosts.length === 0) {
            console.log('No live hosts found for Nuclei scanning');
            return;
        }

        const nucleiTargets = path.join(this.projectDir, 'live-hosts.txt');
        await fs.writeFile(nucleiTargets, liveHosts.join('\n'));

        if (!this.stopped && !this.skipCurrent) {
            console.log('Running Nuclei...');
            // Fixed: Better nuclei command with proper template paths
            const nucleiCmd = `nuclei -l ${nucleiTargets} \
            -t ~/.local/nuclei-templates/http/ \
            -t ~/.local/nuclei-templates/headless/ \
            -rl 150 -c 50 -retries 2 -timeout 10 \
            -severity low,medium,high,critical \
            -jsonl -irr -silent \
            -o ${path.join(this.projectDir, 'nuclei.jsonl')}`;

            const nucleiResult = await this.runCommand(nucleiCmd, 'nuclei.jsonl', 900);


            if (nucleiResult.stdout && !this.stopped) {
                const findings = nucleiResult.stdout.trim().split('\n')
                    .filter(line => line.trim())
                    .map(line => {
                        try {
                            const parsed = JSON.parse(line);
                            // Ensure proper structure
                            return {
                                ...parsed,
                                info: parsed.info || {},
                                host: parsed.host || parsed.url || '',
                                'matched-at': parsed['matched-at'] || parsed.matched_at || parsed.url || '',
                                'template-id': parsed['template-id'] || parsed.templateID || parsed.template_id || ''
                            };
                        } catch (e) {
                            console.log('Failed to parse nuclei line:', line.substring(0, 100));
                            return null;
                        }
                    })
                    .filter(finding => finding !== null);

                this.results.nucleiFindings = findings;
                
                // Sort by severity
                const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
                this.results.nucleiFindings.sort((a, b) => {
                    const severityA = severityOrder[a.info?.severity] ?? 5;
                    const severityB = severityOrder[b.info?.severity] ?? 5;
                    return severityA - severityB;
                });
            }
        }

    } catch (error) {
        if (!this.stopped) {
            console.error('Error running Nuclei:', error);
        }
    }

    if (!this.stopped) {
        console.log(`Found ${this.results.nucleiFindings.length} security findings`);
        await this.saveResults();
        this.updateProgress('Nuclei scan complete', 85);
    }
}
async fuzzing() {
    if (this.stopped) return;
    this.updateProgress('Running directory fuzzing', 90);
    
    try {
        const liveHosts = Object.keys(this.results.technologies).slice(0, 3);
        
        for (const host of liveHosts) {
            if (this.stopped) break;
            
            try {
                console.log(`Running ffuf fuzzing on ${host}...`);
                
                const safeHost = host.replace(/[^a-zA-Z0-9]/g, '_');
                const ffufOutput = path.join(this.projectDir, 'raw-output', `ffuf-${safeHost}.json`);
                
                // Ensure the raw-output directory exists
                await fs.mkdir(path.join(this.projectDir, 'raw-output'), { recursive: true });
                
                // Try multiple wordlist locations
                const wordlists = [
                    '/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt',
                    '/usr/share/wordlists/dirb/common.txt',
                    '/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt',
                    '/usr/share/wordlists/http/httparchive_directories.txt'
                ];
                
                let wordlistToUse = null;
                for (const wordlist of wordlists) {
                    try {
                        await fs.access(wordlist);
                        wordlistToUse = wordlist;
                        break;
                    } catch (e) {
                        // Wordlist doesn't exist, try next one
                    }
                }
                
                if (!wordlistToUse) {
                    console.log('No suitable wordlist found, skipping fuzzing');
                    continue;
                }
                
                const ffufCmd = `ffuf -w "${wordlistToUse}" \\
-u "${host}/FUZZ" \\
-mc 200,201,202,301,302,307,403,405 \\
-t 30 -ac -sf \\
-timeout 10 \\
-recursion -recursion-depth 1 \\
-r \\
-of json -o "${ffufOutput}"`;

                console.log(`Using wordlist: ${wordlistToUse}`);
                const ffufResult = await this.runCommand(ffufCmd, null, 600);
                
                // Check if this specific host was skipped and reset flag
                if (this.skipCurrent) {
                    console.log(`Skipping fuzzing for ${host}, moving to next host`);
                    this.skipCurrent = false;
                    continue;
                }
                
                // Process results if ffuf completed successfully
                if (!this.stopped && ffufResult.code === 0) {
                    try {
                        // Check if output file exists and has content
                        const stats = await fs.stat(ffufOutput);
                        if (stats.size > 0) {
                            const data = await fs.readFile(ffufOutput, 'utf8');
                            const parsed = JSON.parse(data);
                            const results = parsed.results || [];
                            
                            console.log(`Found ${results.length} fuzzing results for ${host}`);
                            
                            if (results.length > 0) {
                                this.results.fuzzing.push({
                                    host: host,
                                    findings: results.map(r => ({
                                        path: r.input?.FUZZ || r.input || 'unknown',
                                        status: r.status || 0,
                                        length: r.length || 0,
                                        words: r.words || 0,
                                        lines: r.lines || 0,
                                        url: `${host}/${r.input?.FUZZ || r.input || ''}`
                                    }))
                                });
                            }
                        } else {
                            console.log(`ffuf output file is empty for ${host}`);
                        }
                    } catch (parseError) {
                        console.warn(`Failed to parse ffuf output for ${host}:`, parseError.message);
                        
                        // Try to read raw output and create basic results
                        try {
                            const rawData = await fs.readFile(ffufOutput, 'utf8');
                            console.log(`Raw ffuf output for ${host}:`, rawData.substring(0, 500));
                        } catch (readError) {
                            console.log(`Could not read raw ffuf output: ${readError.message}`);
                        }
                    }
                } else {
                    console.log(`ffuf command failed for ${host} with code: ${ffufResult.code}`);
                    if (ffufResult.stderr) {
                        console.log(`ffuf stderr: ${ffufResult.stderr}`);
                    }
                }
                
            } catch (error) {
                console.log(`Fuzzing failed for ${host}:`, error.message);
                continue;
            }
        }
        
    } catch (error) {
        if (!this.stopped) {
            console.error('Error in fuzzing:', error);
        }
    }
    
    if (!this.stopped) {
        const totalFindings = this.results.fuzzing.reduce((sum, host) => sum + (host.findings?.length || 0), 0);
        console.log(`Found ${totalFindings} fuzzing results in total`);
        await this.saveResults();
        this.updateProgress('Fuzzing complete', 95);
    }
}

    async runFullRecon() {
        console.log(`Starting reconnaissance for ${this.domain}`);
        await this.initialize();

        try {
            await this.runStep(this.findSubdomains, 'Finding subdomains', 10);
            await this.runStep(this.detectTechnologies, 'Detecting technologies', 30);
            await this.runStep(this.gatherUrls, 'Gathering URLs with GAU', 50);
            await this.runStep(this.waybackMachine, 'Checking Wayback Machine', 65);
            await this.runStep(this.runNuclei, 'Running Nuclei scans', 75);
            await this.runStep(this.fuzzing, 'Running directory fuzzing', 90);

            if (!this.stopped) {
                this.results.status = 'completed';
                this.updateProgress('Recon completed', 100);
                console.log(`Reconnaissance completed for ${this.domain}`);
            } else {
                console.log(`Reconnaissance stopped for ${this.domain}`);
            }

        } catch (error) {
            if (!this.stopped) {
                this.results.status = 'error';
                this.results.error = error.message;
                console.error('Error during recon:', error);
            }
        }

        // Clean up any remaining processes
        this.killAllProcesses();
        await this.saveResults();
        
        // Keep the scan in memory for a while so results can be retrieved
        setTimeout(() => {
            if (activeScans.has(`${this.domain}-${this.results.timestamp}`)) {
                console.log(`Cleaning up scan data for ${this.domain}`);
            }
        }, 3600000); // Clean up after 1 hour
        
        return this.results;
    }
}

// API Routes
// Enhanced API route with better validation and debugging
app.post('/api/start-recon', async (req, res) => {
    console.log('Received recon request:', req.body);
    
    const { domain } = req.body;
    
    if (!domain) {
        console.log('Error: Domain is missing from request');
        return res.status(400).json({ error: 'Domain is required' });
    }

    // Clean the domain input
    const cleanDomain = domain.toString().trim().toLowerCase()
        .replace(/^https?:\/\//, '')  // Remove protocol
        .replace(/^www\./, '')        // Remove www
        .replace(/\/$/, '');          // Remove trailing slash

    console.log('Cleaned domain:', cleanDomain);

    // Enhanced domain validation
    if (!cleanDomain) {
        console.log('Error: Domain is empty after cleaning');
        return res.status(400).json({ error: 'Domain cannot be empty' });
    }

    // Check for basic domain format
    if (!cleanDomain.includes('.')) {
        console.log('Error: Domain does not contain a dot');
        return res.status(400).json({ error: 'Invalid domain format - must contain at least one dot' });
    }

    // More comprehensive domain validation
    const domainRegex = /^[a-zA-Z0-9][a-zA-Z0-9-]{0,61}[a-zA-Z0-9]?\.([a-zA-Z]{2,}\.?)*[a-zA-Z]{2,}$/;
    if (!domainRegex.test(cleanDomain)) {
        console.log('Error: Domain failed regex validation');
        return res.status(400).json({ error: 'Invalid domain format. Please use format like: example.com' });
    }

    // Check if scan is already running for this domain
    const existingScan = Array.from(activeScans.values()).find(scan => 
        scan.domain === cleanDomain && scan.results.status === 'running'
    );
    
    if (existingScan) {
        console.log('Error: Scan already running for domain');
        return res.status(400).json({ error: 'A scan is already running for this domain' });
    }

    try {
        const timestamp = Date.now();
        const scanId = `${cleanDomain}-${timestamp}`;
        console.log('Creating scan with ID:', scanId);
        
        const recon = new ReconFramework(cleanDomain);
        activeScans.set(scanId, recon);

        // Start recon in background
        recon.runFullRecon()
            .then(() => {
                console.log(`Recon process finished for ${cleanDomain}`);
            })
            .catch(error => {
                console.error(`Recon failed for ${cleanDomain}:`, error);
                recon.results.status = 'error';
                recon.results.error = error.message;
            });

        console.log('Scan started successfully');
        res.json({ 
            scanId: scanId,
            message: 'Recon started successfully',
            domain: cleanDomain 
        });
        
    } catch (error) {
        console.error('Error starting recon:', error);
        res.status(500).json({ error: 'Internal server error: ' + error.message });
    }
});

// Enhanced status endpoint with better error handling
app.get('/api/status/:scanId', (req, res) => {
    const { scanId } = req.params;
    console.log('Status request for scan:', scanId);
    
    const recon = activeScans.get(scanId);
    
    if (!recon) {
        console.log('Scan not found:', scanId);
        return res.status(404).json({ error: 'Scan not found' });
    }

    const status = {
        status: recon.results.status,
        progress: recon.results.progress,
        currentStep: recon.results.currentStep,
        domain: recon.results.domain,
        timestamp: recon.results.timestamp
    };
    
    console.log('Returning status:', status);
    res.json(status);
});

// Enhanced results endpoint
app.get('/api/results/:scanId', (req, res) => {
    const { scanId } = req.params;
    console.log('Results request for scan:', scanId);
    
    const recon = activeScans.get(scanId);
    
    if (!recon) {
        console.log('Scan not found for results:', scanId);
        return res.status(404).json({ error: 'Scan not found' });
    }

    // Ensure arrays exist even if empty
    const results = {
        ...recon.results,
        subdomains: recon.results.subdomains || [],
        technologies: recon.results.technologies || {},
        urls: recon.results.urls || [],
        waybackUrls: recon.results.waybackUrls || [],
        nucleiFindings: recon.results.nucleiFindings || [],
        fuzzing: recon.results.fuzzing || []
    };
    
    console.log('Returning results with counts:', {
        subdomains: results.subdomains.length,
        technologies: Object.keys(results.technologies).length,
        urls: results.urls.length,
        wayback: results.waybackUrls.length,
        nuclei: results.nucleiFindings.length,
        fuzzing: results.fuzzing.length
    });
    
    res.json(results);
});

// Enhanced skip endpoint
app.post('/api/skip/:scanId', (req, res) => {
    const { scanId } = req.params;
    console.log('Skip request for scan:', scanId);
    
    const recon = activeScans.get(scanId);
    if (!recon) {
        console.log('Scan not found for skip:', scanId);
        return res.status(404).json({ error: 'Scan not found' });
    }

    if (recon.results.status !== 'running') {
        console.log('Scan not running, cannot skip:', recon.results.status);
        return res.status(400).json({ error: 'Scan is not running' });
    }

    recon.skip();
    console.log('Skip command sent');
    res.json({ message: 'Current step will be skipped' });
});

// Enhanced stop endpoint
app.post('/api/stop/:scanId', (req, res) => {
    const { scanId } = req.params;
    console.log('Stop request for scan:', scanId);
    
    const recon = activeScans.get(scanId);
    if (!recon) {
        console.log('Scan not found for stop:', scanId);
        return res.status(404).json({ error: 'Scan not found' });
    }

    if (recon.results.status !== 'running') {
        console.log('Scan not running, cannot stop:', recon.results.status);
        return res.status(400).json({ error: 'Scan is not running' });
    }

    recon.stop();
    console.log('Stop command sent');
    res.json({ message: 'Scan stopped, partial results available' });
});

app.get('/api/scans', (req, res) => {
    const scans = Array.from(activeScans.entries()).map(([id, recon]) => ({
        id,
        domain: recon.domain,
        status: recon.results.status,
        progress: recon.results.progress,
        timestamp: recon.results.timestamp
    }));
    
    res.json(scans);
});

// Add this endpoint after the existing API routes
app.get('/api/scans/history', async (req, res) => {
    try {
        const resultsDir = './recon-results';
        const domains = await fs.readdir(resultsDir);
        const scans = [];

        for (const domain of domains) {
            const domainPath = path.join(resultsDir, domain);
            const stats = await fs.stat(domainPath);
            
            if (stats.isDirectory()) {
                try {
                    const resultsFile = path.join(domainPath, 'results.json');
                    const resultsData = await fs.readFile(resultsFile, 'utf8');
                    const results = JSON.parse(resultsData);
                    
                    scans.push({
                        domain: domain,
                        timestamp: results.timestamp,
                        status: results.status,
                        subdomainCount: results.subdomains?.length || 0,
                        vulnerabilityCount: results.nucleiFindings?.length || 0,
                        urlCount: results.urls?.length || 0
                    });
                } catch (error) {
                    // Skip invalid result files
                    console.log(`Skipping invalid results for ${domain}`);
                }
            }
        }

        // Sort by timestamp (newest first)
        scans.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
        res.json(scans);
    } catch (error) {
        console.error('Error listing scan history:', error);
        res.status(500).json({ error: 'Failed to load scan history' });
    }
});

// Add endpoint to load specific historical scan
app.get('/api/scans/history/:domain', async (req, res) => {
    try {
        const { domain } = req.params;
        const resultsFile = path.join('./recon-results', domain, 'results.json');
        
        const resultsData = await fs.readFile(resultsFile, 'utf8');
        const results = JSON.parse(resultsData);
        
        res.json(results);
    } catch (error) {
        console.error('Error loading historical scan:', error);
        res.status(404).json({ error: 'Scan results not found' });
    }
});
// Serve the main page
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'index.html'));
});

// Health check endpoint
app.get('/api/health', (req, res) => {
    res.json({ 
        status: 'ok', 
        activeScans: activeScans.size,
        timestamp: new Date().toISOString()
    });
});

app.get('/api/subdomain-urls/:scanId/:subdomain', (req, res) => {
    const { scanId, subdomain } = req.params;
    console.log('Subdomain URLs request for scan:', scanId, 'subdomain:', subdomain);
    
    const recon = activeScans.get(scanId);
    
    if (!recon) {
        console.log('Scan not found:', scanId);
        return res.status(404).json({ error: 'Scan not found' });
    }

    const decodedSubdomain = decodeURIComponent(subdomain);
    const response = {
        subdomain: decodedSubdomain,
        urls: recon.results.subdomainUrls?.[decodedSubdomain] || [],
        waybackUrls: recon.results.subdomainWaybackUrls?.[decodedSubdomain] || []
    };
    
    console.log(`Returning ${response.urls.length} URLs and ${response.waybackUrls.length} wayback URLs for ${decodedSubdomain}`);
    res.json(response);
});

app.listen(PORT, () => {
    console.log(`Bug Bounty Recon Framework running on http://localhost:${PORT}`);
    console.log(`Results will be saved in ./recon-results/`);
    
    // Create results directory if it doesn't exist
    fs.mkdir('./recon-results', { recursive: true }).catch(console.error);
});

module.exports = app;