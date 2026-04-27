package com.example;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import javax.script.ScriptEngine;
import javax.script.ScriptEngineManager;
import javax.script.ScriptException;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathConstants;
import javax.xml.xpath.XPathFactory;
import org.w3c.dom.Document;
import org.xml.sax.SAXException;

/**
 * Intentional insecure patterns in a separate compilation unit (SAST demo only).
 */
public final class AdditionalSastIssues {

    private AdditionalSastIssues() {
    }

    /**
     * Collects more sinks for static analysis; not safe to call with hostile input.
     */
    public static void runForAudit(String userFileName, String userPattern, String userScript) throws Exception {
        unsafeXmlParse(userFileName);
        extractZipToDir(userFileName, new File("extract"));
        vulnerableRegex(userPattern);
        dynamicXPath(userFileName, userScript);
        evalUserScript(userScript);
    }

    // CWE-611: XML parsed without hardening (external entities, etc.)
    private static void unsafeXmlParse(String name) throws ParserConfigurationException, IOException, SAXException {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        DocumentBuilder b = f.newDocumentBuilder();
        try (FileInputStream in = new FileInputStream(new File(name))) {
            b.parse(in);
        }
    }

    // CWE-22 / "Zip slip": path from entry name combined with target dir
    @SuppressWarnings("all")
    private static void extractZipToDir(String zipName, File dest) throws IOException {
        try (ZipInputStream zin = new ZipInputStream(new FileInputStream(new File(zipName)))) {
            ZipEntry e;
            while ((e = zin.getNextEntry()) != null) {
                File out = new File(dest, e.getName());
                try (FileOutputStream fos = new FileOutputStream(out)) {
                    zin.transferTo(fos);
                }
            }
        }
    }

    // CWE-1333: regex built from tainted / external input
    @SuppressWarnings("all")
    private static void vulnerableRegex(String pattern) {
        Pattern p = Pattern.compile(pattern);
        p.matcher("a".repeat(64)).find();
    }

    // XPath built from uncontrolled input
    @SuppressWarnings("all")
    private static void dynamicXPath(String xmlName, String userKey) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        Document d = f.newDocumentBuilder().parse(new FileInputStream(new File(xmlName)));
        XPathFactory xf = XPathFactory.newInstance();
        XPath x = xf.newXPath();
        x.evaluate("//item[@id='" + userKey + "']", d, XPathConstants.NODE);
    }

    // CWE-94: arbitrary script evaluation
    @SuppressWarnings("all")
    private static void evalUserScript(String userScript) throws ScriptException {
        ScriptEngine e = new ScriptEngineManager().getEngineByName("nashorn");
        if (e == null) {
            return;
        }
        e.eval(userScript);
    }
}
