package com.subgraph.orchid.directory;

import java.io.Closeable;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.WritableByteChannel;
import java.util.List;

import com.subgraph.orchid.Document;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.crypto.TorRandom;
import com.subgraph.orchid.logging.Logger;

public class DirectoryStoreFile {
    private static final Logger logger = Logger.getInstance(DirectoryStoreFile.class);
    private final static ByteBuffer EMPTY_BUFFER = ByteBuffer.allocate(0);
    private final static TorRandom random = new TorRandom();

    private final TorConfig config;
    private final String cacheFilename;

    private RandomAccessFile openFile;

    private boolean openFileFailed;
    private boolean oldTempFilesRemoved;
    private boolean directoryCreationFailed;

    DirectoryStoreFile(TorConfig config, String cacheFilename) {
        this.config = config;
        this.cacheFilename = cacheFilename;
    }

    public void writeData(ByteBuffer data) {
        final File tempFile = createTempFile();
        final FileOutputStream fos = openFileOutputStream(tempFile);
        if(fos == null) {
            return;
        }
        try {
            writeAllToChannel(fos.getChannel(), data);
            quietClose(fos);
            installTempFile(tempFile);
        } catch (IOException e) {
            logger.warn("I/O error writing to temporary cache file "+ tempFile + " : "+ e);
            return;
        } finally {
            quietClose(fos);
            tempFile.delete();
        }
    }

    public void writeDocuments(List<? extends Document> documents) {
        final File tempFile = createTempFile();
        final FileOutputStream fos = openFileOutputStream(tempFile);
        if(fos == null) {
            return;
        }
        try {
            writeDocumentsToChannel(fos.getChannel(), documents);
            quietClose(fos);
            installTempFile(tempFile);
        } catch (IOException e) {
            logger.warn("I/O error writing to temporary cache file "+ tempFile + " : "+ e);
            return;
        } finally {
            quietClose(fos);
            tempFile.delete();
        }
    }

    private FileOutputStream openFileOutputStream(File file) {
        try {
            createDirectoryIfMissing();
            return new FileOutputStream(file);
        } catch (FileNotFoundException e) {
            logger.warn("Failed to open file "+ file + " : "+ e);
            return null;
        }
    }

    public void appendDocuments(List<? extends Document> documents) {
        if(!ensureOpened()) {
            return;
        }
        try {
            final FileChannel channel = openFile.getChannel();
            channel.position(channel.size());
            writeDocumentsToChannel(channel, documents);
            channel.force(true);
        } catch (IOException e) {
            logger.warn("I/O error writing to cache file "+ cacheFilename);
            return;
        }
    }

    public ByteBuffer loadContents() {
        if(!(fileExists() && ensureOpened())) {
            return EMPTY_BUFFER;
        }

        try {
            return readAllFromChannel(openFile.getChannel());
        } catch (IOException e) {
            logger.warn("I/O error reading cache file "+ cacheFilename + " : "+ e);
            return EMPTY_BUFFER;
        }
    }

    private ByteBuffer readAllFromChannel(FileChannel channel) throws IOException {
        channel.position(0);
        final ByteBuffer buffer = createBufferForChannel(channel);
        while(buffer.hasRemaining()) {
            if(channel.read(buffer) == -1) {
                logger.warn("Unexpected EOF reading from cache file");
                return EMPTY_BUFFER;
            }
        }
        buffer.rewind();
        return buffer;
    }

    private ByteBuffer createBufferForChannel(FileChannel channel) throws IOException {
        final int sz = (int) (channel.size() & 0xFFFFFFFF);
        return ByteBuffer.allocateDirect(sz);
    }

    void close() {
        if(openFile != null) {
            quietClose(openFile);
            openFile = null;
        }
    }

    private boolean fileExists() {
        final File file = getFile();
        return file.exists();
    }

    private boolean ensureOpened() {
        if(openFileFailed) {
            return false;
        }
        if(openFile != null) {
            return true;
        }
        openFile = openFile();
        return openFile != null;
    }

    private RandomAccessFile openFile() {
        try {
            final File f = new File(config.getDataDirectory(), cacheFilename);
            createDirectoryIfMissing();
            return new RandomAccessFile(f, "rw");
        } catch (FileNotFoundException e) {
            openFileFailed = true;
            logger.warn("Failed to open cache file "+ cacheFilename);
            return null;
        }
    }

    private void installTempFile(File tempFile) {
        close();
        final File target = getFile();
        /*
         * Over the old file in one step, where the system can: deleting it
         * first left a moment without either, and a process that was killed
         * just then lost its guards with the state file (3.6.1).  Windows
         * does not rename over a file.
         */
        if(!tempFile.renameTo(target)) {
            if(target.exists() && !target.delete()) {
                logger.warn("Failed to delete file "+ target);
            }
            if(!tempFile.renameTo(target)) {
                logger.warn("Failed to rename temp file "+ tempFile +" to "+ target);
            }
        }
        tempFile.delete();
        ensureOpened();
    }

    /*
     * Not with File#deleteOnExit(), which keeps every name in memory for as
     * long as the process runs, and does nothing if it is killed.
     */
    private File createTempFile() {
        if(!oldTempFilesRemoved) {
            oldTempFilesRemoved = true;
            removeOldTempFiles();
        }
        final long n = random.nextLong();
        return new File(config.getDataDirectory(), cacheFilename + Long.toString(n));
    }

    /* Those that a killed process left.  A day old, not to take another's away. */
    private void removeOldTempFiles() {
        final File[] files = config.getDataDirectory().listFiles();
        if(files == null) {
            return;
        }
        final long before = System.currentTimeMillis() - 24 * 60 * 60 * 1000L;
        for(File f: files) {
            final String name = f.getName();
            if(name.startsWith(cacheFilename) && name.substring(cacheFilename.length()).matches("[0-9]{5,19}")
                    && f.lastModified() < before) {
                f.delete();
            }
        }
    }

    private void writeDocumentsToChannel(FileChannel channel, List<? extends Document> documents) throws IOException {
        for(Document d: documents) {
            writeAllToChannel(channel, d.getRawDocumentBytes());
        }
    }

    private void writeAllToChannel(WritableByteChannel channel, ByteBuffer data) throws IOException {
        data.rewind();
        while(data.hasRemaining()) {
            channel.write(data);
        }
    }

    private void quietClose(Closeable closeable) {
        try {
            closeable.close();
        } catch (IOException e) {
            //swallow
        }
    }

    private File getFile() {
        return new File(config.getDataDirectory(), cacheFilename);
    }

    public void remove() {
        close();
        getFile().delete();
    }

    private void createDirectoryIfMissing() {
        if(directoryCreationFailed) {
            return;
        }
        final File dd = config.getDataDirectory();
        if(!dd.exists()) {
            if(!dd.mkdirs()) {
                directoryCreationFailed = true;
                logger.warn("Failed to create data directory "+ dd);
            }
        }
    }
}
