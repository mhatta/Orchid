package com.subgraph.orchid.http.post;

import com.subgraph.orchid.http.NameValuePair;
import com.subgraph.orchid.http.TorRequest;
import java.util.List;

/**
 * A form POST over Tor, sent once whatever the answer.
 *
 * @deprecated since 3.2.0, to be removed in 4.0.  This small HTTP client
 * decodes bodies one byte per character (UTF-8 text is garbled), speaks
 * HTTP/1.0 without redirects, gzip or chunked bodies, reads whole bodies
 * into memory and hides errors.  Use an HTTP client of your choice (OkHttp,
 * for one) over {@link com.subgraph.orchid.TorClient#getSocketFactory(String)},
 * with names resolved by the exit (see the README).
 */
@Deprecated
public class TorPostRequest extends TorRequest{
    private final List<NameValuePair> params;
    
    private TorPostRequest(String url, List<NameValuePair> params){
        super(url);
        this.params = params;
    }
    
    public static TorPostRequest getInstance(String url, List<NameValuePair> params){
        return new TorPostRequest(url, params);
    }
    
    @Override
    public void executeRequest() throws Exception{
        if(url.toLowerCase().startsWith("https")){
            request = TorSocketHttpsPost.getInstance(url, params, super.getSslContext());
        } else{
            request = TorSocketHttpPost.getInstance(url, params);
        }
        
        super.executeRequest();
    }
}