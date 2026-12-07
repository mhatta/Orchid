package com.subgraph.orchid.http.get;

import com.subgraph.orchid.http.TorRequest;

/**
 * A GET over Tor.
 *
 * @deprecated since 3.2.0, to be removed in 4.0.  This small HTTP client
 * decodes bodies one byte per character (UTF-8 text is garbled), speaks
 * HTTP/1.0 without redirects, gzip or chunked bodies, reads whole bodies
 * into memory and hides errors.  Use an HTTP client of your choice (OkHttp,
 * for one) over {@link com.subgraph.orchid.TorClient#getSocketFactory(String)},
 * with names resolved by the exit (see the README).
 */
@Deprecated
public class TorGetRequest extends TorRequest{
    protected TorGetRequest(String url){
        super(url);
    }
    
    public static TorGetRequest getInstance(String url){
        return new TorGetRequest(url);
    }
    
    /* GET has no side effects: sent again after a server error */
    @Override
    protected boolean isRetryable(int statusCode) {
        return statusCode >= 500;
    }

    @Override
    public void executeRequest() throws Exception{
        if(url.toLowerCase().startsWith("https")){
            request = TorSocketHttpsGet.getInstance(url, super.getSslContext());
        } else{
            request = TorSocketHttpGet.getInstance(url);
        }
        
        super.executeRequest();
    }
}