const express = require('express');
const multer = require('multer');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(cors());
app.use(express.json({ limit: '50mb' }));
app.use(express.static('public'));

// Ensure directories exist
const uploadsDir = path.join(__dirname, 'uploads');
const encryptedDir = path.join(__dirname, 'encrypted');
const tempDir = path.join(__dirname, 'temp');

[uploadsDir, encryptedDir, tempDir].forEach(dir => {
    if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
    }
});

// Multer configuration for file uploads
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, uploadsDir);
    },
    filename: (req, file, cb) => {
        cb(null, `${Date.now()}-${file.originalname}`);
    }
});

const upload = multer({ 
    storage: storage,
    limits: {
        fileSize: 100 * 1024 * 1024 // 100MB limit
    }
});

// AES Encryption Configuration
const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 16;
const SALT_LENGTH = 64;
const TAG_LENGTH = 16;
const KEY_LENGTH = 32;

// Helper function to derive key from password
function deriveKey(password, salt) {
    return crypto.pbkdf2Sync(password, salt, 100000, KEY_LENGTH, 'sha512');
}

// Encrypt file
function encryptFile(inputPath, outputPath, password) {
    return new Promise((resolve, reject) => {
        try {
            const salt = crypto.randomBytes(SALT_LENGTH);
            const iv = crypto.randomBytes(IV_LENGTH);
            const key = deriveKey(password, salt);
            
            const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
            
            const input = fs.createReadStream(inputPath);
            const output = fs.createWriteStream(outputPath);
            
            // Write salt and IV to beginning of file
            output.write(salt);
            output.write(iv);
            
            input.pipe(cipher).pipe(output);
            
            output.on('finish', () => {
                // Get authentication tag and append it
                const tag = cipher.getAuthTag();
                fs.appendFileSync(outputPath, tag);
                resolve();
            });
            
            output.on('error', reject);
            input.on('error', reject);
            
        } catch (error) {
            reject(error);
        }
    });
}

// Decrypt file
function decryptFile(inputPath, outputPath, password) {
    return new Promise((resolve, reject) => {
        try {
            const fileStats = fs.statSync(inputPath);
            const fileSize = fileStats.size;
            
            if (fileSize < SALT_LENGTH + IV_LENGTH + TAG_LENGTH) {
                throw new Error('File is too small to be a valid encrypted file');
            }
            
            const input = fs.createReadStream(inputPath);
            
            // Read salt, IV, and tag from file
            let salt, iv, tag;
            let dataBuffer = Buffer.alloc(0);
            
            input.on('data', (chunk) => {
                dataBuffer = Buffer.concat([dataBuffer, chunk]);
                
                if (!salt && dataBuffer.length >= SALT_LENGTH) {
                    salt = dataBuffer.slice(0, SALT_LENGTH);
                    dataBuffer = dataBuffer.slice(SALT_LENGTH);
                }
                
                if (!iv && dataBuffer.length >= IV_LENGTH) {
                    iv = dataBuffer.slice(0, IV_LENGTH);
                    dataBuffer = dataBuffer.slice(IV_LENGTH);
                }
                
                if (!tag && dataBuffer.length >= fileSize - SALT_LENGTH - IV_LENGTH) {
                    const remainingData = dataBuffer.slice(0, -TAG_LENGTH);
                    tag = dataBuffer.slice(-TAG_LENGTH);
                    dataBuffer = remainingData;
                    
                    // Now we have all parts, create decipher
                    const key = deriveKey(password, salt);
                    const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
                    decipher.setAuthTag(tag);
                    
                    const output = fs.createWriteStream(outputPath);
                    
                    // Write the remaining data
                    if (dataBuffer.length > 0) {
                        output.write(decipher.update(dataBuffer));
                    }
                    
                    output.write(decipher.final());
                    output.end();
                    
                    output.on('finish', resolve);
                    output.on('error', reject);
                }
            });
            
            input.on('error', reject);
            input.on('end', () => {
                if (!tag) {
                    reject(new Error('Invalid encrypted file format'));
                }
            });
            
        } catch (error) {
            reject(error);
        }
    });
}

// Routes

// Upload file with encryption
app.post('/api/upload', upload.single('file'), async (req, res) => {
    try {
        if (!req.file) {
            return res.status(400).json({ error: 'No file uploaded' });
        }
        
        const { encryptionKey } = req.body;
        if (!encryptionKey || encryptionKey.length < 16) {
            return res.status(400).json({ error: 'Encryption key must be at least 16 characters' });
        }
        
        const originalFile = req.file.path;
        const encryptedFilename = `encrypted-${req.file.filename}`;
        const encryptedFile = path.join(encryptedDir, encryptedFilename);
        
        await encryptFile(originalFile, encryptedFile, encryptionKey);
        
        // Clean up original file
        fs.unlinkSync(originalFile);
        
        res.json({
            message: 'File uploaded and encrypted successfully',
            fileId: encryptedFilename,
            originalName: req.file.originalname,
            size: req.file.size,
            uploadedAt: new Date().toISOString()
        });
        
    } catch (error) {
        console.error('Upload error:', error);
        res.status(500).json({ error: 'Failed to encrypt file' });
    }
});

// Get list of encrypted files
app.get('/api/files', (req, res) => {
    try {
        const files = fs.readdirSync(encryptedDir)
            .filter(file => file.startsWith('encrypted-'))
            .map(file => {
                const stats = fs.statSync(path.join(encryptedDir, file));
                const originalName = file.replace('encrypted-', '').replace(/^\d+-/, '');
                return {
                    id: file,
                    originalName: originalName,
                    size: stats.size,
                    uploadedAt: stats.mtime
                };
            });
        
        res.json(files);
    } catch (error) {
        console.error('File list error:', error);
        res.status(500).json({ error: 'Failed to get file list' });
    }
});

// Download and decrypt file
app.post('/api/download/:fileId', async (req, res) => {
    try {
        const { fileId } = req.params;
        const { decryptionKey } = req.body;
        
        if (!decryptionKey) {
            return res.status(400).json({ error: 'Decryption key required' });
        }
        
        const encryptedFile = path.join(encryptedDir, fileId);
        if (!fs.existsSync(encryptedFile)) {
            return res.status(404).json({ error: 'File not found' });
        }
        
        const tempFilename = `temp-${Date.now()}-${fileId.replace('encrypted-', '')}`;
        const tempFile = path.join(tempDir, tempFilename);
        
        await decryptFile(encryptedFile, tempFile, decryptionKey);
        
        // Get original filename from encrypted filename
        const originalName = fileId.replace('encrypted-', '').replace(/^\d+-/, '');
        
        res.download(tempFile, originalName, (err) => {
            // Clean up temp file after download
            if (fs.existsSync(tempFile)) {
                fs.unlinkSync(tempFile);
            }
            if (err) {
                console.error('Download error:', err);
            }
        });
        
    } catch (error) {
        console.error('Download error:', error);
        
        // Clean up temp file on error
        const tempFile = path.join(tempDir, `temp-${Date.now()}-${req.params.fileId.replace('encrypted-', '')}`);
        if (fs.existsSync(tempFile)) {
            fs.unlinkSync(tempFile);
        }
        
        res.status(500).json({ 
            error: error.message.includes('invalid') ? 'Invalid decryption key' : 'Failed to decrypt file' 
        });
    }
});

// Delete encrypted file
app.delete('/api/files/:fileId', (req, res) => {
    try {
        const { fileId } = req.params;
        const filePath = path.join(encryptedDir, fileId);
        
        if (fs.existsSync(filePath)) {
            fs.unlinkSync(filePath);
            res.json({ message: 'File deleted successfully' });
        } else {
            res.status(404).json({ error: 'File not found' });
        }
    } catch (error) {
        console.error('Delete error:', error);
        res.status(500).json({ error: 'Failed to delete file' });
    }
});

// Health check endpoint
app.get('/api/health', (req, res) => {
    res.json({ 
        status: 'OK', 
        timestamp: new Date().toISOString(),
        service: 'Secure File Portal API'
    });
});

// Serve frontend (if you want to serve the HTML from the same server)
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Error handling middleware
app.use((error, req, res, next) => {
    console.error('Unhandled error:', error);
    res.status(500).json({ error: 'Internal server error' });
});

// Start server
app.listen(PORT, () => {
    console.log(`Secure File Portal Server running on port ${PORT}`);
    console.log(`Upload directory: ${uploadsDir}`);
    console.log(`Encrypted files directory: ${encryptedDir}`);
});

module.exports = app;
