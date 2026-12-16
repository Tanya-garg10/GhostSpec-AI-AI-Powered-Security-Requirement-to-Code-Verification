import { createRequire } from 'module';

export interface DocumentParserAdapter {
  supports(filename: string, mimeType?: string): boolean;
  parse(buffer: Buffer, filename: string): Promise<string>;
}

export class TxtDocumentParser implements DocumentParserAdapter {
  supports(filename: string, mimeType?: string): boolean {
    return filename.toLowerCase().endsWith('.txt') || filename.toLowerCase().endsWith('.md') || mimeType === 'text/plain';
  }

  async parse(buffer: Buffer): Promise<string> {
    return buffer.toString('utf8').replace(/\r\n/g, '\n').trim();
  }
}

export class PdfDocumentParser implements DocumentParserAdapter {
  supports(filename: string, mimeType?: string): boolean {
    return filename.toLowerCase().endsWith('.pdf') || mimeType === 'application/pdf';
  }

  async parse(buffer: Buffer): Promise<string> {
    if (buffer.subarray(0, 4).toString('ascii') !== '%PDF') {
      throw new Error('Invalid PDF header. Please upload a valid PDF document.');
    }

    const require = createRequire(import.meta.url);
    try {
      const pdfParse = require('pdf-parse/lib/pdf-parse.js') as (buf: Buffer) => Promise<{ text: string }>;
      const parsed = await pdfParse(buffer);
      const text = (parsed.text || '').replace(/\r\n/g, '\n').trim();
      if (!text) {
        throw new Error('PDF contains no extractable text (scanned image-only PDFs are not supported without OCR).');
      }
      return text;
    } catch (err) {
      if (err instanceof Error && err.message.includes('extractable text')) {
        throw err;
      }
      throw new Error(`Failed to parse PDF document: ${err instanceof Error ? err.message : 'unknown parser error'}`);
    }
  }
}

export class DocumentParserRegistry {
  private adapters: DocumentParserAdapter[] = [
    new TxtDocumentParser(),
    new PdfDocumentParser(),
  ];

  async parseDocument(buffer: Buffer, filename: string, mimeType?: string): Promise<{ text: string; fileType: 'txt' | 'pdf' }> {
    const adapter = this.adapters.find((a) => a.supports(filename, mimeType));
    if (!adapter) {
      throw new Error('Unsupported requirements document format. Upload .txt, .md, or .pdf files.');
    }
    const text = await adapter.parse(buffer, filename);
    const fileType = filename.toLowerCase().endsWith('.pdf') ? 'pdf' : 'txt';
    return { text, fileType };
  }
}
