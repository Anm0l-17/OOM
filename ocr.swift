// Offline OCR using macOS Vision. Usage: ocr <image> -> prints recognized text
import Vision
import AppKit
guard CommandLine.arguments.count > 1,
      let img = NSImage(contentsOfFile: CommandLine.arguments[1]),
      let cg = img.cgImage(forProposedRect: nil, context: nil, hints: nil) else { exit(1) }
let req = VNRecognizeTextRequest()
req.recognitionLevel = .accurate
req.usesLanguageCorrection = true
do { try VNImageRequestHandler(cgImage: cg).perform([req]) } catch { exit(2) }
for o in req.results ?? [] { if let t = o.topCandidates(1).first { print(t.string) } }
